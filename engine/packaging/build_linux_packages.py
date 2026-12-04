#!/usr/bin/env python3
"""Build Dexmond MIE Linux packages (.deb and .tar.gz) plus SHA256SUMS.

Layout of `.deb`:
  - `/opt/dexmond-mie/` (programs `mie`, `mie-service`, non-root helper
    `mie-autostart`, `README.txt`, `licenses/...`, and optional `lib/` + `plugins/`
    when `WITH_UI=ON`)
  - `/usr/bin/mie` (`#!/bin/sh` wrapper around `/opt/dexmond-mie/mie`)
  - `/etc/xdg/autostart/dexmond-mie-service.desktop` (starts `mie-service` per
    user at desktop sign-in via `mie-autostart`, which exits immediately if UID=0)
  - `DEBIAN/postrm` cleans `/opt/dexmond-mie` and `/etc/xdg/autostart/dexmond-mie-service.desktop`
    on `purge`, leaving user data in `$HOME` untouched.
  - `DEBIAN/postinst` removes every ACL from `/opt/dexmond-mie` on `configure` (install and upgrade)
    with `setfacl -P -b -R` (no symlink followed; the folder must be a real root:root directory); the
    package depends on `acl`, and the install fails if that fails (reviewer r-01, B-5162; B-5164:
    a default ACL on /opt was inherited by the installed files).

Handles `MIE_LINUX_GPG_KEY_ID` signing placeholder: when empty, marks `.deb`
Description with `UNSIGNED TEST BUILD`, names packages with `UNSIGNED-TEST-BUILD`,
and logs that GPG signing of `SHA256SUMS` was skipped.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import shutil
import subprocess
import sys
import tarfile
import textwrap
from pathlib import Path

PACKAGING_DIR = Path(__file__).resolve().parent
WORDING_FILE = PACKAGING_DIR / "wording.json"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def md5_file(path: Path) -> str:
    h = hashlib.md5()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_tar_gz(
    stage_dir: Path, out_dir: Path, archive_stem: str
) -> Path:
    tar_path = out_dir / f"{archive_stem}.tar.gz"
    exec_names = {"mie", "mie-service", "mie-worker", "mie-ui"}

    def reset_tarinfo(ti: tarfile.TarInfo) -> tarfile.TarInfo:
        ti.uid = 0
        ti.gid = 0
        ti.uname = "root"
        ti.gname = "root"
        ti.mtime = 1700000000
        if ti.isdir():
            ti.mode = 0o755
        else:
            name = os.path.basename(ti.name)
            if name in exec_names or name.endswith(".so") or ".so." in name:
                ti.mode = 0o755
            else:
                ti.mode = 0o644
        return ti

    with tarfile.open(tar_path, "w:gz") as tf:
        tf.add(stage_dir, arcname=archive_stem, filter=reset_tarinfo)
    return tar_path


def compute_shlibs_depends(
    binaries: list[Path], work_dir: Path, private_lib_dir: Path | None = None
) -> str:
    shlib_work = work_dir / "shlibdeps"
    if shlib_work.exists():
        shutil.rmtree(shlib_work)
    (shlib_work / "debian").mkdir(parents=True)
    (shlib_work / "debian" / "control").write_text(
        "Source: dexmond-mie\n\nPackage: dexmond-mie\nArchitecture: amd64\nDescription: temp\n",
        encoding="utf-8",
    )
    cmd = ["dpkg-shlibdeps", "-O"]
    if private_lib_dir is not None and private_lib_dir.is_dir():
        cmd.extend([f"-l{private_lib_dir}", "--ignore-missing-info"])
    cmd.extend(str(b) for b in binaries)
    out = subprocess.run(
        cmd, cwd=str(shlib_work), check=True, capture_output=True, text=True
    )
    for line in out.stdout.splitlines():
        if line.startswith("shlibs:Depends="):
            return line.split("=", 1)[1].strip()
    raise RuntimeError(f"dpkg-shlibdeps did not output shlibs:Depends: {out.stdout} {out.stderr}")


def format_deb_description(wording: dict, signed: bool) -> str:
    fs = wording["fixed_sentences"]
    lin = wording["linux"]
    synopsis = lin["deb_synopsis_signed"] if signed else lin["deb_synopsis_unsigned"]

    paragraphs: list[str] = []
    if not signed:
        paragraphs.append(wording["unsigned_notice"])
    paragraphs.extend(
        [
            fs["what_it_does"],
            fs["account_boundary"],
            fs["linux_scope"],
            fs["scan_scope"],
        ]
    )

    body_lines: list[str] = []
    for idx, para in enumerate(paragraphs):
        if idx > 0:
            body_lines.append(" .")
        for wrapped in textwrap.wrap(para, width=76, break_long_words=False, break_on_hyphens=False):
            body_lines.append(f" {wrapped}")

    return synopsis + "\n" + "\n".join(body_lines)


def set_clean_permissions(deb_root: Path) -> None:
    exec_rel_paths = {
        "opt/dexmond-mie/mie",
        "opt/dexmond-mie/mie-service",
        "opt/dexmond-mie/mie-worker",
        "opt/dexmond-mie/mie-ui",
        "opt/dexmond-mie/mie-autostart",
        "usr/bin/mie",
        "usr/bin/mie-ui",
        "DEBIAN/postinst",
        "DEBIAN/postrm",
    }
    for p in [deb_root, *deb_root.rglob("*")]:
        if p.is_symlink():
            continue
        if p.is_dir():
            os.chmod(p, 0o755)
        else:
            rel = p.relative_to(deb_root).as_posix()
            if rel in exec_rel_paths:
                os.chmod(p, 0o755)
            else:
                os.chmod(p, 0o644)


def build_deb(
    stage_dir: Path,
    out_dir: Path,
    work_dir: Path,
    wording: dict,
    version: str,
    short_sha: str,
    signed: bool,
    with_ui: bool,
) -> Path:
    deb_root = work_dir / "deb-root"
    if deb_root.exists():
        shutil.rmtree(deb_root)

    opt_dir = deb_root / "opt" / "dexmond-mie"
    usr_bin = deb_root / "usr" / "bin"
    debian_dir = deb_root / "DEBIAN"

    shutil.copytree(stage_dir, opt_dir)
    usr_bin.mkdir(parents=True, exist_ok=True)
    debian_dir.mkdir(parents=True, exist_ok=True)

    # Non-root opt-in XDG autostart helper inside /opt/dexmond-mie/ (MV-5)
    autostart_helper = opt_dir / "mie-autostart"
    autostart_helper.write_text(
        "#!/bin/sh\n"
        "set -eu\n"
        'if [ "$(id -u)" -eq 0 ]; then\n'
        "    exit 0\n"
        "fi\n"
        'case "${1:-}" in\n'
        "    --enable)\n"
        '        cfg="${XDG_CONFIG_HOME:-$HOME/.config}/autostart"\n'
        '        mkdir -p "$cfg"\n'
        '        cp /opt/dexmond-mie/dexmond-mie-service.desktop "$cfg/dexmond-mie-service.desktop"\n'
        "        exit 0\n"
        "        ;;\n"
        "    --disable)\n"
        '        cfg="${XDG_CONFIG_HOME:-$HOME/.config}/autostart"\n'
        '        rm -f "$cfg/dexmond-mie-service.desktop"\n'
        "        exit 0\n"
        "        ;;\n"
        "esac\n"
        "exec /opt/dexmond-mie/mie-service\n",
        encoding="utf-8",
    )

    # /usr/bin/mie command-line wrapper
    mie_wrapper = usr_bin / "mie"
    mie_wrapper.write_text(
        "#!/bin/sh\n"
        "set -eu\n"
        'exec /opt/dexmond-mie/mie "$@"\n',
        encoding="utf-8",
    )
    if with_ui and (opt_dir / "mie-ui").is_file():
        (usr_bin / "mie-ui").write_text(
            "#!/bin/sh\n"
            "set -eu\n"
            'if [ -z "${QT_QPA_PLATFORM:-}" ] && [ -n "${WAYLAND_DISPLAY:-}" ] && '
            "[ ! -e /opt/dexmond-mie/plugins/platforms/libqwayland-generic.so ]; then\n"
            "    export QT_QPA_PLATFORM=xcb\n"
            "fi\n"
            'exec /opt/dexmond-mie/mie-ui "$@"\n',
            encoding="utf-8",
        )
        # System-wide desktop launcher and 256x256 app icon for Show Applications / quick launch
        icon_src = PACKAGING_DIR.parent / "ui" / "assets" / "dexmond-mie.png"
        if icon_src.is_file():
            icon_dst = deb_root / "usr" / "share" / "icons" / "hicolor" / "256x256" / "apps" / "dexmond-mie.png"
            icon_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(icon_src, icon_dst)
        app_desktop = deb_root / "usr" / "share" / "applications" / "dexmond-mie.desktop"
        app_desktop.parent.mkdir(parents=True, exist_ok=True)
        app_desktop.write_text(
            "[Desktop Entry]\n"
            "Type=Application\n"
            "Version=1.0\n"
            f"Name={wording['product_name']}\n"
            "GenericName=Malware Inspection Engine\n"
            f"Comment={wording['fixed_sentences']['what_it_does']}\n"
            "Exec=/usr/bin/mie-ui\n"
            "Icon=dexmond-mie\n"
            "Terminal=false\n"
            "Categories=System;Security;Utility;\n"
            "Keywords=malware;scanner;security;yara;dexmond;mie;\n"
            "StartupNotify=true\n"
            "StartupWMClass=mie-ui\n",
            encoding="utf-8",
        )

    # Opt-in autostart desktop entry template (never installed system-wide in /etc/xdg/autostart)
    desktop_file = opt_dir / "dexmond-mie-service.desktop"
    desktop_file.write_text(
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Version=1.0\n"
        f"Name={wording['linux']['desktop_name']}\n"
        f"Comment={wording['fixed_sentences']['what_it_does']}\n"
        "Exec=/opt/dexmond-mie/mie-autostart\n"
        "TryExec=/opt/dexmond-mie/mie-service\n"
        "Terminal=false\n"
        "NoDisplay=true\n"
        "StartupNotify=false\n"
        "X-GNOME-Autostart-enabled=true\n",
        encoding="utf-8",
    )

    elf_binaries = [
        opt_dir / "mie",
        opt_dir / "mie-service",
        opt_dir / "mie-worker",
    ]
    if with_ui and (opt_dir / "mie-ui").is_file():
        elf_binaries.append(opt_dir / "mie-ui")
    depends = compute_shlibs_depends(elf_binaries, work_dir, opt_dir / "lib")
    if with_ui and (opt_dir / "mie-ui").is_file():
        # Bundled libQt6Gui / libQt6XcbQpa / libQt6Core load these system libraries at runtime;
        # declare them explicitly so `apt install ./dexmond-mie_*.deb` works on minimal Ubuntu/Debian.
        ui_runtime_deps = (
            "libgl1, libegl1, libdbus-1-3, libfontconfig1, libfreetype6, "
            "libglib2.0-0t64 | libglib2.0-0, libxkbcommon0, libxkbcommon-x11-0, "
            "libxcb1, libxcb-cursor0, libxcb-icccm4, libxcb-image0, libxcb-keysyms1, "
            "libxcb-randr0, libxcb-render-util0, libxcb-shape0, libxcb-shm0, "
            "libxcb-sync1, libxcb-xfixes0, libxcb-xinerama0, libxcb-xkb1"
        )
        depends = f"{depends}, {ui_runtime_deps}"

    total_bytes = sum(
        p.stat().st_size
        for p in deb_root.rglob("*")
        if p.is_file() and "DEBIAN" not in p.parts
    )
    installed_kib = max(1, math.ceil(total_bytes / 1024))

    deb_version = (
        f"{version}+git{short_sha}-1"
        if signed
        else f"{version}+git{short_sha}~UNSIGNED-1"
    )
    description = format_deb_description(wording, signed)
    control_text = (
        "Package: dexmond-mie\n"
        f"Version: {deb_version}\n"
        "Section: utils\n"
        "Priority: optional\n"
        "Architecture: amd64\n"
        f"Installed-Size: {installed_kib}\n"
        f"Depends: {depends}, acl\n"
        "Maintainer: Dexmond Engineering <support@dexmond.com>\n"
        f"Description: {description}\n"
    )
    (debian_dir / "control").write_text(control_text, encoding="utf-8")

    md5_lines: list[str] = []
    for p in sorted(deb_root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(deb_root).as_posix()
        if rel.startswith("DEBIAN/") or rel.startswith("etc/"):
            continue
        md5_lines.append(f"{md5_file(p)}  {rel}")
    (debian_dir / "md5sums").write_text("\n".join(md5_lines) + "\n", encoding="utf-8")

    # On configure (install and upgrade): no ACL may remain on the product tree, whatever default ACL
    # its parent folder carries. set -e: if setfacl fails, the install fails.
    # The folder itself must be a real directory owned by root:root, not a symlink, and -P follows no symlink.
    (debian_dir / "postinst").write_text(
        "#!/bin/sh\n"
        "set -e\n"
        'if [ "$1" = "configure" ]; then\n'
        "    if [ -L /opt/dexmond-mie ] || [ ! -d /opt/dexmond-mie ] || \\\n"
        '       [ "$(stat -c %u:%g /opt/dexmond-mie)" != "0:0" ]; then\n'
        '        echo "dexmond-mie: /opt/dexmond-mie is not a plain folder owned by root; its ACLs were not removed" >&2\n'
        "        exit 1\n"
        "    fi\n"
        "    setfacl -P -b -R /opt/dexmond-mie\n"
        "fi\n"
        "exit 0\n",
        encoding="utf-8",
    )

    (debian_dir / "postrm").write_text(
        "#!/bin/sh\n"
        "set -e\n"
        'if [ "$1" = "purge" ]; then\n'
        "    rm -rf /opt/dexmond-mie\n"
        "fi\n"
        "exit 0\n",
        encoding="utf-8",
    )

    set_clean_permissions(deb_root)

    deb_name = f"dexmond-mie_{deb_version}_amd64.deb"
    deb_path = out_dir / deb_name
    subprocess.run(
        ["dpkg-deb", "--root-owner-group", "-Zxz", "--build", str(deb_root), str(deb_path)],
        check=True,
    )
    return deb_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Build Dexmond MIE Linux .deb and .tar.gz")
    parser.add_argument("--manifest", default="build-pkg/stage-manifest.json")
    parser.add_argument("--out-dir", default="build-pkg/out")
    parser.add_argument("--work-dir", default="build-pkg/linux-work")
    parser.add_argument("--log-file", default="build-pkg/linux-build.log")
    args = parser.parse_args()

    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    wording = json.loads(WORDING_FILE.read_text(encoding="utf-8"))
    stage_dir = Path(manifest["stage_dir"]).resolve()
    out_dir = Path(args.out_dir).resolve()
    work_dir = Path(args.work_dir).resolve()
    log_path = Path(args.log_file).resolve()

    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)
    log_path.parent.mkdir(parents=True, exist_ok=True)

    log_lines: list[str] = []
    gpg_key_id = os.environ.get("MIE_LINUX_GPG_KEY_ID", "").strip()
    signed = bool(gpg_key_id)
    version = manifest["version"]
    short_sha = manifest["short_sha"]
    with_ui = bool(manifest["with_ui"])

    tar_stem = (
        f"dexmond-mie-{version}-{short_sha}-linux-x64"
        if signed
        else f"dexmond-mie-{version}-{short_sha}-linux-x64-UNSIGNED"
    )
    tar_path = build_tar_gz(stage_dir, out_dir, tar_stem)
    deb_path = build_deb(
        stage_dir, out_dir, work_dir, wording, version, short_sha, signed, with_ui
    )

    # Record SHA-256 of every staged file and shared library (including Qt6 when WITH_UI=ON) (MV-4)
    staged_sha_lines = [
        f"{entry['sha256']}  {entry['path']}" for entry in manifest.get("files", [])
    ]
    staged_sha_path = out_dir / "STAGED_SHA256SUMS"
    staged_sha_path.write_text("\n".join(staged_sha_lines) + "\n", encoding="ascii")

    packages = [deb_path, tar_path, staged_sha_path]
    sha_lines: list[str] = []
    for pkg in packages:
        digest = sha256_file(pkg)
        line = f"{digest}  {pkg.name}"
        sha_lines.append(line)
        print(f"BUILT {pkg.name} ({pkg.stat().st_size} bytes) sha256={digest}", flush=True)
        log_lines.append(line)

    sha256sums_path = out_dir / "SHA256SUMS"
    sha256sums_path.write_text("\n".join(sha_lines) + "\n", encoding="ascii")

    if signed:
        sig_path = out_dir / "SHA256SUMS.asc"
        msg = f"Signing SHA256SUMS with GPG key MIE_LINUX_GPG_KEY_ID={gpg_key_id}"
        print(msg, flush=True)
        log_lines.append(msg)
        subprocess.run(
            [
                "gpg",
                "--batch",
                "--yes",
                "--local-user",
                gpg_key_id,
                "--armor",
                "--detach-sign",
                "--output",
                str(sig_path),
                str(sha256sums_path),
            ],
            check=True,
        )
    else:
        skip_msg = (
            "SIGNING SKIPPED: MIE_LINUX_GPG_KEY_ID is empty; SHA256SUMS is unsigned "
            "(UNSIGNED)."
        )
        print(skip_msg, flush=True)
        log_lines.append(skip_msg)

    meta = {
        "deb_path": str(deb_path),
        "deb_name": deb_path.name,
        "tar_path": str(tar_path),
        "tar_name": tar_path.name,
        "sha256sums_path": str(sha256sums_path),
        "log_file": str(log_path),
        "version": version,
        "commit": manifest["commit"],
        "short_sha": short_sha,
        "signed": signed,
    }
    (out_dir / "linux-pkg-metadata.json").write_text(
        json.dumps(meta, indent=2) + "\n", encoding="utf-8"
    )
    log_path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
