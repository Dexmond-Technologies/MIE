#!/usr/bin/env python3
"""Linux packaging acceptance tests (L-1 through L-10, plus Debian 13 container mode).

Modes:
  - Default (`ubuntu-latest` host): runs L-1 through L-8 and reports `WITH_UI=ON`
    as `NOT RUN`.
  - `--debian-container <deb_path>`: runs inside a `debian:13` container to verify
    the built `.deb` installs (`dpkg -i`), runs as a non-root user, never starts
    for root, and purges cleanly (`dpkg --purge`) on Debian 13 as well.
  - `--user-smoke <mie_bin> <service_bin>`: internal helper invoked as a non-root
    user to verify `mie version`, `mie-service` default-endpoint `ping`/`status`,
    Unix-only socket check, `ldd`, and `mie shutdown`.
"""
from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import pwd
import re
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

from common_checks import (
    APPROVED_DATA_SHA256,
    APPROVED_REPUTATION_SHA256,
    LINUX_PACKAGE_PROGRAMS,
    PINS_PATH,
    own_files_line,
    REPO_ROOT,
    check_licenses_and_notices,
    check_wording,
    check_worker_and_no_forbidden_programs,
    find_created_keys_or_signatures,
    pinned_trust_data_self_test,
    is_allowed_program,
    is_program,
)
from own_files_evidence import explain as own_files_evidence

results: list[tuple[str, str, str]] = []


def record(case_id: str, status: str, detail: str) -> None:
    assert status in ("PASS", "FAIL", "NOT RUN")
    print(f"{status}  {case_id}: {detail}", flush=True)
    results.append((case_id, status, detail))


def p2_1_through(mie_cmd: list, env=None) -> tuple[bool, str]:
    """P2-1 (D-5) through the INSTALLED release programs: every unopened container format is named
    (container_not_unpacked) and not fully scanned; zip and tar.gz are opened."""
    import tempfile as _tempfile
    from p2_1_samples import check_results, make_samples
    with _tempfile.TemporaryDirectory(prefix="mie-p21-") as folder:
        expected = make_samples(folder)
        done = subprocess.run([*mie_cmd, "--json", "scan", folder], capture_output=True, text=True, env=env,
                              timeout=600)
    results = {}
    for line in done.stdout.splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        result = record.get("result") or {}
        results[Path(record.get("path", "")).name] = {
            "categories": sorted({f.get("category") for f in result.get("findings", [])}),
            "descriptions": [f.get("description", "") for f in result.get("findings", [])],
            "state": result.get("state"),
            "verdict": result.get("verdict"),
        }
    problems = check_results(expected, results, never_clean=True)
    return not problems, (f"{len(expected)} samples; problems: {problems}" if problems else f"{len(expected)} samples as expected")


def non_unix_sockets_of(pid: int) -> tuple[int, int]:
    """Return `(total_sockets, non_unix_sockets)` held by `pid`."""
    fd_dir = f"/proc/{pid}/fd"
    inodes: set[str] = set()
    for fd in os.listdir(fd_dir):
        try:
            target = os.readlink(os.path.join(fd_dir, fd))
        except OSError:
            continue
        if target.startswith("socket:[") and target.endswith("]"):
            inodes.add(target[len("socket:[") : -1])
    if not inodes:
        return 0, 0
    unix_inodes: set[str] = set()
    with open("/proc/net/unix", encoding="utf-8") as f:
        next(f, None)
        for line in f:
            parts = line.split()
            if len(parts) >= 7:
                unix_inodes.add(parts[6])
    non_unix = sum(1 for ino in inodes if ino not in unix_inodes)
    return len(inodes), non_unix


# The kernel's socket tables as /proc/<pid>/net/<name> shows them for that process, with the column
# that holds the inode (reviewer r-01: name every socket before any rule about it changes).
SOCKET_TABLES = (
    ("unix", 6), ("netlink", -1), ("packet", -1),
    ("tcp", 9), ("tcp6", 9), ("udp", 9), ("udp6", 9), ("raw", 9), ("raw6", 9),
)


def inodes_in_table(path: str, column: int) -> set[str] | str:
    """The inodes listed in one socket table, or the error text if it cannot be read."""
    found: set[str] = set()
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            next(f, None)
            for line in f:
                parts = line.split()
                if parts and (column < 0 or len(parts) > column):
                    found.add(parts[column])
    except OSError as e:
        return f"unreadable ({e.strerror})"
    return found


def socket_inodes_of(pid: int) -> frozenset[str]:
    """The socket inodes `pid` holds now (from /proc/<pid>/fd)."""
    found: set[str] = set()
    fd_dir = f"/proc/{pid}/fd"
    for fd in os.listdir(fd_dir):
        try:
            target = os.readlink(os.path.join(fd_dir, fd))
        except OSError:
            continue
        if target.startswith("socket:[") and target.endswith("]"):
            found.add(target[len("socket:[") : -1])
    return frozenset(found)


def wait_for_stable_sockets(pid: int, reads: int = 3, gap_s: float = 0.2, limit_s: float = 10.0) -> tuple[bool, list[list[str]]]:
    """Wait until `pid` holds the same socket set in `reads` reads `gap_s` apart, at most `limit_s`.
    At 8c753fb the connection of a scan that had just ended was still closing when the check read it
    (measured at d1a06bd, L-7); the check must judge the settled set (reviewer r-01)."""
    deadline = time.monotonic() + limit_s
    history: list[frozenset[str]] = []
    while True:
        history.append(socket_inodes_of(pid))
        last = history[-reads:]
        if len(last) == reads and all(s == last[0] for s in last):
            return True, [sorted(s) for s in last]
        if time.monotonic() >= deadline:
            return False, [sorted(s) for s in last]
        time.sleep(gap_s)


def sockets_outside_own_unix(pid: int) -> list[str]:
    """Stricter than non_unix_sockets_of: every socket of `pid` must be in its OWN /proc/<pid>/net/unix,
    and none may be in one of its non-unix tables; each exception is named."""
    problems: list[str] = []
    inodes = socket_inodes_of(pid)
    tables = {name: inodes_in_table(f"/proc/{pid}/net/{name}", col) for name, col in SOCKET_TABLES}
    own_unix = tables["unix"]
    if isinstance(own_unix, str):
        return [f"the service's /proc/{pid}/net/unix is {own_unix}"]
    for inode in sorted(inodes):
        if inode not in own_unix:
            problems.append(f"inode {inode} is not in the service's own /proc/{pid}/net/unix")
        for name, table in tables.items():
            if name != "unix" and not isinstance(table, str) and inode in table:
                problems.append(f"inode {inode} is in the service's /proc/{pid}/net/{name}")
    return problems


def describe_sockets(pid: int) -> str:
    """Diagnostic only, never a verdict: each socket of `pid` with its fd numbers and the tables that
    list it (the process's own /proc/<pid>/net/* and this test's /proc/net/unix), and the `ss -axp`
    and `ss -anp` lines of the process."""
    by_inode: dict[str, list[str]] = {}
    fd_dir = f"/proc/{pid}/fd"
    try:
        fds = sorted(os.listdir(fd_dir), key=lambda s: int(s) if s.isdigit() else -1)
    except OSError as e:
        return f"cannot list {fd_dir} ({e.strerror})"
    for fd in fds:
        try:
            target = os.readlink(os.path.join(fd_dir, fd))
        except OSError:
            continue
        if target.startswith("socket:[") and target.endswith("]"):
            by_inode.setdefault(target[len("socket:[") : -1], []).append(fd)
    tables = {name: inodes_in_table(f"/proc/{pid}/net/{name}", col) for name, col in SOCKET_TABLES}
    own_unix = inodes_in_table("/proc/net/unix", 6)
    parts: list[str] = []
    unreadable = [f"{name} {t}" for name, t in tables.items() if isinstance(t, str)]
    if unreadable:
        parts.append("tables not read: " + ", ".join(unreadable))
    for inode, fd_list in sorted(by_inode.items()):
        where = [name for name, t in tables.items() if not isinstance(t, str) and inode in t]
        in_own = "unreadable" if isinstance(own_unix, str) else ("yes" if inode in own_unix else "no")
        parts.append(
            f"inode {inode} fd {','.join(fd_list)}: in the service's {', '.join(where) if where else 'no table'}"
            f"; in this test's /proc/net/unix: {in_own}"
        )
    for cmd in (["ss", "-axp"], ["ss", "-anp"]):
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.TimeoutExpired) as e:
            parts.append(f"{' '.join(cmd)}: not run ({e})")
            continue
        mine = [" ".join(line.split()) for line in out.splitlines() if f"pid={pid}," in line]
        parts.append(f"{' '.join(cmd)} for pid {pid}: " + (" || ".join(mine) if mine else "no line"))
    return " | ".join(parts)


def check_ldd_no_missing(binaries: list[Path]) -> tuple[bool, str]:
    missing: list[str] = []
    for b in binaries:
        out = subprocess.run(
            ["ldd", str(b)], check=True, capture_output=True, text=True
        )
        for line in out.stdout.splitlines():
            if "not found" in line:
                missing.append(f"{b}: {line.strip()}")
    if missing:
        return False, "; ".join(missing)
    return True, f"ldd clean for {[b.name for b in binaries]}"


def run_normal_user_smoke(
    mie_bin: Path, svc_bin: Path, elf_bins: list[Path] | None = None
) -> tuple[bool, str]:
    if os.geteuid() == 0:
        return False, "refusing to run normal-user smoke check as root (UID 0)"

    if mie_bin == Path("/usr/bin/mie") and Path("/opt/dexmond-mie/mie-worker").is_file():
        worker_bin = Path("/opt/dexmond-mie/mie-worker")
        default_elfs = [Path("/opt/dexmond-mie/mie"), svc_bin, worker_bin]
        ui_bin = Path("/opt/dexmond-mie/mie-ui")
    else:
        worker_bin = mie_bin.parent / "mie-worker"
        default_elfs = [mie_bin, svc_bin, worker_bin]
        ui_bin = mie_bin.parent / "mie-ui"
    if ui_bin.is_file():
        default_elfs.append(ui_bin)

    if elf_bins is None:
        elf_bins = default_elfs

    ldd_ok, ldd_detail = check_ldd_no_missing(elf_bins)
    if not ldd_ok:
        return False, ldd_detail

    ver = subprocess.run([str(mie_bin), "version"], capture_output=True, text=True, timeout=15)
    if ver.returncode != 0 or not ver.stdout.strip().startswith("mie "):
        return False, f"mie version failed: rc={ver.returncode} out={ver.stdout!r} err={ver.stderr!r}"

    wkr = subprocess.run([str(worker_bin)], input="", capture_output=True, text=True, timeout=15)
    if wkr.returncode != 43 or "mie-worker: main reached" not in wkr.stderr:
        return (
            False,
            f"mie-worker unconfined start check failed: rc={wkr.returncode} stderr={wkr.stderr!r}",
        )

    svc = subprocess.Popen(
        [str(svc_bin)], stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    try:
        ready = False
        for _ in range(600):
            ping = subprocess.run([str(mie_bin), "ping"], capture_output=True, text=True, timeout=10)
            if ping.returncode == 0:
                body = json.loads(ping.stdout.strip())
                if body.get("ok") is True and body.get("pong") is True:
                    ready = True
                    break
            if svc.poll() is not None:
                break
            time.sleep(0.1)
        if not ready:
            err_s = svc.stderr.read().decode("utf-8", "replace") if svc.stderr and svc.poll() is not None else ""
            return False, f"mie-service failed to answer ping on default endpoint ({err_s})"

        st_body: dict = {}
        waited = time.time()
        while True:  # ping and status are answered at once; the engine is "starting" until a worker is ready
            st = subprocess.run([str(mie_bin), "status"], capture_output=True, text=True, timeout=10)
            if st.returncode != 0:
                return False, f"mie status failed: rc={st.returncode} err={st.stderr}"
            st_body = json.loads(st.stdout.strip())
            if st_body.get("engine") != "starting" or time.time() - waited > 120:
                break
            time.sleep(0.1)
        if (
            st_body.get("ok") is not True
            or st_body.get("engine") != "ready"
            or st_body.get("rules") != "ON"
            or st_body.get("reputation_sha256") != APPROVED_REPUTATION_SHA256
            or st_body.get("pid") != svc.pid
        ):
            return False, f"unexpected status body: {st_body}"

        # One scan through the installed service and its confined worker: a plain text file is CLEAN.
        with tempfile.TemporaryDirectory(prefix="mie-pkg-scan-") as scan_dir:
            plain = Path(scan_dir) / "plain.txt"
            plain.write_bytes(b"A plain text file with nothing in it worth a finding.\n" * 20)
            sc = subprocess.run([str(mie_bin), "scan", str(plain)], capture_output=True, text=True, timeout=180)
        if sc.returncode != 0 or not sc.stdout.startswith("CLEAN"):
            return False, f"mie scan of a plain text file: rc={sc.returncode} out={sc.stdout!r} err={sc.stderr!r}"

        # MIE's own installed files, data included: never MALICIOUS, never MEDIUM or above (§21.1).
        own_root = Path("/opt/dexmond-mie") if mie_bin == Path("/usr/bin/mie") else mie_bin.parent
        own = subprocess.run([str(mie_bin), "--json", "scan", str(own_root)], capture_output=True, text=True,
                             timeout=1800)
        own_lines = [json.loads(x) for x in own.stdout.splitlines() if x.strip()]
        own_ok, own_detail = own_files_line(own_lines)
        print(f"own files ({own_root}): {own_detail}", flush=True)
        if not own_ok:
            print(own_files_evidence(own_lines, own_root), flush=True)
            return False, f"MIE's own files: {own_detail}"
        p21_ok, p21_detail = p2_1_through([str(mie_bin)])
        print(f"P2-1 through the installed programs: {p21_detail}", flush=True)
        if not p21_ok:
            return False, f"P2-1: {p21_detail}"

        def socket_diag() -> str:
            # On failure every socket is named twice, 1 s apart (r-01).
            first = describe_sockets(svc.pid)
            time.sleep(1)
            second = describe_sockets(svc.pid)
            return f"SOCKET-DIAG read 1: {first}; SOCKET-DIAG read 2 (1 s later): {second}"

        # The scan's own connection may still be closing: judge the settled socket set only.
        settled, last_sets = wait_for_stable_sockets(svc.pid)
        if not settled:
            return False, (
                f"socket check failed: the service's socket set did not settle within 10 s "
                f"(last reads, 200 ms apart: {last_sets}); {socket_diag()}"
            )
        total_sock, non_unix = non_unix_sockets_of(svc.pid)
        outside = sockets_outside_own_unix(svc.pid)
        if total_sock < 1 or non_unix != 0 or outside:
            return False, (
                f"socket check failed: total_sockets={total_sock}, non_unix_sockets={non_unix}"
                f"{'; ' + '; '.join(outside) if outside else ''}; {socket_diag()}"
            )

        shut = subprocess.run([str(mie_bin), "shutdown"], capture_output=True, text=True, timeout=10)
        if shut.returncode != 0:
            return False, f"mie shutdown failed: rc={shut.returncode}"
        exit_rc = svc.wait(timeout=15)
        if exit_rc != 0:
            return False, f"mie-service exited with {exit_rc} after shutdown"
    finally:
        if svc.poll() is None:
            svc.kill()
            svc.wait(timeout=10)

    return (
        True,
        f"uid={os.geteuid()} {ver.stdout.strip()!r}, ping/status ok (engine ready, rules ON), plain file CLEAN, "
        f"sockets=(unix={total_sock}, non_unix={non_unix}; set settled over 3 reads 200 ms apart, "
        f"every one in the service's own unix table, none in another), {ldd_detail}",
    )


SECOND_LAUNCH_LINE = "mie-ui: MIE is already open; showing that window"  # engine/ui/src/ui_strings.cpp
# kRaiseWithServerTime: the first window's raise took a fresh X server time (GNOME fix, MIE 1.1.2)
RAISE_TIME_RE = re.compile(r"mie-ui: raise with a fresh X server time (\d+)")


def check_ui_single_instance(ui_bin: Path) -> tuple[bool, str]:
    """L-10: the installed mie-ui started twice gives one process (owner bug B-7154, r-01 B-7158).

    The package ships only Qt's xcb platform plugin, so both launches run on a private Xvfb display
    (no TCP listener). Both use a test endpoint in a private temporary folder, so the window endpoint is
    "<endpoint>.ui" there and no background service is started.
    """
    xvfb = shutil.which("Xvfb")
    if xvfb is None:
        return False, "Xvfb is not installed on this runner (the package ships only the xcb platform plugin)"
    display = ":97"
    x_socket = Path(f"/tmp/.X11-unix/X{display[1:]}")
    with tempfile.TemporaryDirectory(prefix="mie-ui-one-") as tmp:
        os.chmod(tmp, 0o700)
        endpoint = str(Path(tmp) / "svc.sock")
        ui_socket = endpoint + ".ui"
        args = [str(ui_bin), "--endpoint", endpoint, "--no-splash"]
        env = dict(os.environ, DISPLAY=display, QT_QPA_PLATFORM="xcb")
        if x_socket.exists():  # r-01 F4: never attach to an X server this check did not start
            return False, f"{x_socket} exists before the check: display {display} is already in use"
        first_err_path = Path(tmp) / "first-mie-ui.stderr"  # r-01 F3: a file, not an undrained pipe
        x_server = subprocess.Popen([xvfb, display, "-nolisten", "tcp", "-screen", "0", "1280x800x24"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        first = None
        first_err = open(first_err_path, "wb")
        try:
            for _ in range(100):
                if x_socket.exists() or x_server.poll() is not None:
                    break
                time.sleep(0.1)
            if not x_socket.exists():
                return False, f"Xvfb {display} did not start (exit {x_server.poll()})"

            first = subprocess.Popen(args, env=env, stdout=subprocess.DEVNULL, stderr=first_err)
            listening = False
            for _ in range(300):
                if first.poll() is not None:
                    break
                probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    probe.connect(ui_socket)  # sends nothing; the window drops it unanswered
                    listening = True
                    break
                except OSError:
                    time.sleep(0.1)
                finally:
                    probe.close()
            if not listening:
                first_err.flush()
                err = first_err_path.read_bytes().decode("utf-8", "replace")
                return False, f"the first mie-ui never listened on {ui_socket} (exit {first.poll()}; {err.strip()})"

            try:
                second = subprocess.run(args, env=env, capture_output=True, text=True, timeout=30)
            except subprocess.TimeoutExpired as exc:  # run() has killed it; a hang must not stop L-5 and later
                return False, f"second launch did not exit within 30 s (killed): stderr={exc.stderr!r}"
            if second.returncode != 0 or SECOND_LAUNCH_LINE not in second.stderr:
                return False, f"second launch: rc={second.returncode} stderr={second.stderr.strip()!r}"
            time.sleep(0.5)
            if first.poll() is not None:
                return False, f"the first window exited ({first.returncode}) after the second launch"
            running = []
            for pid_entry in os.listdir("/proc"):
                if not pid_entry.isdigit():
                    continue
                try:
                    cmdline = Path(f"/proc/{pid_entry}/cmdline").read_bytes().split(b"\0")
                except OSError:
                    continue
                if cmdline and cmdline[0].endswith(b"mie-ui") and endpoint.encode() in cmdline:
                    running.append(int(pid_entry))
            if running != [first.pid]:
                return False, f"mie-ui processes on the test endpoint: {running}, expected only {first.pid}"
            # The first window's raise must have taken a fresh X server time (> 0). Xvfb has no window manager,
            # so this shows the code path ran on xcb, not what a desktop does with the request.
            raise_time = None
            for _ in range(50):
                first_err.flush()
                match = RAISE_TIME_RE.search(first_err_path.read_bytes().decode("utf-8", "replace"))
                if match is not None:
                    raise_time = int(match.group(1))
                    break
                time.sleep(0.1)
            if raise_time is None or raise_time <= 0:
                err = first_err_path.read_bytes().decode("utf-8", "replace")
                return False, f"the first window's raise did not report a fresh X server time > 0: {err.strip()!r}"
            if first.poll() is not None:
                return False, f"the first window exited ({first.returncode}) after its raise"
            return True, (
                f"installed {ui_bin} started twice on Xvfb {display}: the second exited 0 ({SECOND_LAUNCH_LINE!r}), "
                f"one mie-ui process runs (pid {first.pid}), and its raise took a fresh X server time "
                f"({raise_time}); test endpoint in a private temporary folder"
            )
        finally:
            if first is not None and first.poll() is None:
                first.kill()
                first.wait(timeout=10)
            if x_server.poll() is None:
                x_server.kill()
                x_server.wait(timeout=10)
            first_err.close()


def snapshot_system_tree() -> set[str]:
    """Snapshot filesystem paths outside ephemeral/virtual/workspace mounts."""
    prune_Exact = {
        "/proc",
        "/sys",
        "/dev",
        "/run",
        "/tmp",
        "/var/tmp",
        "/var/cache",
        "/var/log",
        "/home",
        "/mnt",
        "/media",
        "/work",
        "/mie-src",
        str(REPO_ROOT),
    }
    paths: set[str] = set()
    for root, dirs, files in os.walk("/", followlinks=False):
        dirs[:] = [
            d
            for d in dirs
            if os.path.join(root, d) not in prune_Exact
        ]
        for d in dirs:
            paths.add(os.path.join(root, d))
        for f in files:
            paths.add(os.path.join(root, f))
    return paths


def is_dpkg_db_path(p: str) -> bool:
    return p == "/var/lib/dpkg" or p.startswith("/var/lib/dpkg/")


def run_root_cmd(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    if os.geteuid() == 0:
        return subprocess.run(cmd, check=True, capture_output=True, text=True)
    return subprocess.run(["sudo", "-n", *cmd], check=True, capture_output=True, text=True)


def verify_deb_lifecycle(deb_path: Path, prefix: str = "") -> None:
    tag = lambda code: f"{prefix}{code}" if prefix else code

    pins = json.loads(PINS_PATH.read_text(encoding="utf-8"))
    expected_files_modes = {
        "/opt/dexmond-mie/mie": 0o755,
        "/opt/dexmond-mie/mie-service": 0o755,
        "/opt/dexmond-mie/mie-worker": 0o755,
        "/opt/dexmond-mie/mie-autostart": 0o755,
        "/opt/dexmond-mie/dexmond-mie-service.desktop": 0o644,
        "/opt/dexmond-mie/README.txt": 0o644,
        "/opt/dexmond-mie/data/scoring.json": 0o644,
        "/opt/dexmond-mie/data/reputation.json": 0o644,
        "/opt/dexmond-mie/data/trusted_publishers.json": 0o644,
        "/opt/dexmond-mie/data/trust/authenticode_roots.pem": 0o644,
        "/opt/dexmond-mie/licenses/THIRD-PARTY-NOTICES.txt": 0o644,
        "/usr/bin/mie": 0o755,
    }
    for lib_name, lib_meta in pins["libraries"].items():
        if lib_meta.get("shipped", True):
            expected_files_modes[f"/opt/dexmond-mie/licenses/{lib_name}-LICENSE.txt"] = 0o644

    before = snapshot_system_tree()
    usr_bin_before = set(os.listdir("/usr/bin"))
    run_root_cmd(["dpkg", "-i", str(deb_path)])
    after_install = snapshot_system_tree()
    usr_bin_after = set(os.listdir("/usr/bin"))

    with_ui = os.path.isfile("/opt/dexmond-mie/mie-ui")
    if with_ui:
        expected_files_modes.update(
            {
                "/opt/dexmond-mie/mie-ui": 0o755,
                "/usr/bin/mie-ui": 0o755,
                "/usr/share/applications/dexmond-mie.desktop": 0o644,
                "/usr/share/icons/hicolor/256x256/apps/dexmond-mie.png": 0o644,
                "/opt/dexmond-mie/qt.conf": 0o644,
                "/opt/dexmond-mie/plugins/platforms/libqxcb.so": 0o644,
                "/opt/dexmond-mie/licenses/LGPL-3.0.txt": 0o644,
                "/opt/dexmond-mie/licenses/GPL-3.0.txt": 0o644,
                "/opt/dexmond-mie/licenses/QT-LGPL-NOTICE.txt": 0o644,
                "/opt/dexmond-mie/licenses/QT-SOURCE-OFFER.txt": 0o644,
                "/opt/dexmond-mie/licenses/qtbase-LICENSE.txt": 0o644,
            }
        )

    # ---- L-3 -------------------------------------------------------------------------
    l3_errors: list[str] = []
    if os.path.lexists("/etc/xdg/autostart/dexmond-mie-service.desktop"):
        l3_errors.append("unexpected global /etc/xdg/autostart/dexmond-mie-service.desktop (autostart must be opt-in)")
    for fpath, exp_mode in expected_files_modes.items():
        if not os.path.lexists(fpath):
            l3_errors.append(f"missing {fpath}")
            continue
        st = os.lstat(fpath)
        if st.st_uid != 0 or st.st_gid != 0:
            l3_errors.append(f"{fpath} owner is {st.st_uid}:{st.st_gid}, expected 0:0")
        mode = stat.S_IMODE(st.st_mode)
        if mode != exp_mode:
            l3_errors.append(f"{fpath} mode is {oct(mode)}, expected {oct(exp_mode)}")
        if mode & 0o6000:
            l3_errors.append(f"{fpath} has setuid/setgid bit ({oct(mode)})")

    for approved_path, approved_sha256 in APPROVED_DATA_SHA256.items():
        installed = Path("/opt/dexmond-mie/data") / approved_path
        if installed.is_file():
            digest = hashlib.sha256(installed.read_bytes()).hexdigest()
            if digest != approved_sha256:
                l3_errors.append(f"{installed} has sha256 {digest}, the approved file has {approved_sha256}")

    for root_str, dirs, files in os.walk("/opt/dexmond-mie"):
        for item in [*dirs, *files]:
            full = os.path.join(root_str, item)
            st = os.lstat(full)
            if stat.S_IMODE(st.st_mode) & 0o6000:
                l3_errors.append(f"setuid/setgid found on {full}")

    added = after_install - before
    allowed_outside_dpkg = {
        "/opt",
        "/opt/dexmond-mie",
        "/usr/bin/mie",
    }
    if with_ui:
        allowed_outside_dpkg.update(
            {
                "/usr/bin/mie-ui",
                "/usr/share/applications",
                "/usr/share/applications/dexmond-mie.desktop",
                "/usr/share/icons",
                "/usr/share/icons/hicolor",
                "/usr/share/icons/hicolor/256x256",
                "/usr/share/icons/hicolor/256x256/apps",
                "/usr/share/icons/hicolor/256x256/apps/dexmond-mie.png",
            }
        )
    stray = [
        p
        for p in sorted(added)
        if not (
            is_dpkg_db_path(p)
            or p in allowed_outside_dpkg
            or p.startswith("/opt/dexmond-mie/")
        )
    ]
    if stray:
        l3_errors.append(f"files outside permitted paths: {stray}")

    record(
        tag("L-3"),
        "PASS" if not l3_errors else "FAIL",
        "all expected files present with root:root and expected modes, no setuid, no stray files"
        if not l3_errors
        else "; ".join(l3_errors),
    )

    # ---- L-4 -------------------------------------------------------------------------
    if os.geteuid() != 0:
        l4_ok, l4_detail = run_normal_user_smoke(
            Path("/usr/bin/mie"), Path("/opt/dexmond-mie/mie-service")
        )
        home_data_dir = Path.home() / ".local" / "share" / "dexmond-mie"
    else:
        pw = pwd.getpwnam("mieuser")
        runtime_dir = Path(f"/run/user/{pw.pw_uid}")
        runtime_dir.mkdir(parents=True, exist_ok=True)
        os.chown(runtime_dir, pw.pw_uid, pw.pw_gid)
        os.chmod(runtime_dir, 0o700)
        home_data_dir = Path(pw.pw_dir) / ".local" / "share" / "dexmond-mie"

        def drop_privs() -> None:
            os.setgid(pw.pw_gid)
            os.setuid(pw.pw_uid)

        sub_env = {
            "HOME": pw.pw_dir,
            "USER": "mieuser",
            "LOGNAME": "mieuser",
            "XDG_RUNTIME_DIR": str(runtime_dir),
            "PATH": "/usr/bin:/bin",
        }
        sub = subprocess.run(
            [
                sys.executable,
                str(Path(__file__).resolve()),
                "--user-smoke",
                "/usr/bin/mie",
                "/opt/dexmond-mie/mie-service",
            ],
            preexec_fn=drop_privs,
            env=sub_env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        l4_ok = sub.returncode == 0
        l4_detail = (sub.stdout.strip() + " " + sub.stderr.strip()).strip()

    record(tag("L-4"), "PASS" if l4_ok else "FAIL", l4_detail)

    # ---- L-10 (one MIE window per user; ubuntu-latest host only) ----------------------
    if not prefix:
        installed_ui = Path("/opt/dexmond-mie/mie-ui")
        if installed_ui.is_file():
            l10_ok, l10_detail = check_ui_single_instance(installed_ui)
            record("L-10", "PASS" if l10_ok else "FAIL", l10_detail)
        else:
            record("L-10", "NOT RUN", "mie-ui is not installed (WITH_UI=OFF)")

    # ---- L-5 -------------------------------------------------------------------------
    l5_errors: list[str] = []
    # Check no mie-service runs as root (/proc/<pid>/comm is world-readable)
    for pid_entry in os.listdir("/proc"):
        if not pid_entry.isdigit():
            continue
        try:
            comm = Path(f"/proc/{pid_entry}/comm").read_text(encoding="utf-8").strip()
            st_proc = os.stat(f"/proc/{pid_entry}")
            if comm == "mie-service" and st_proc.st_uid == 0:
                l5_errors.append(f"mie-service running as root (pid={pid_entry})")
        except OSError:
            continue

    # Verify /opt/dexmond-mie/mie-autostart invoked as root exits 0 immediately without starting mie-service
    run_root_cmd(["/opt/dexmond-mie/mie-autostart"])
    root_sock_chk = run_root_cmd(
        ["sh", "-c", "if [ -e /root/.cache/dexmond-mie/service.sock ]; then echo EXISTS; fi"]
    )
    if "EXISTS" in root_sock_chk.stdout:
        l5_errors.append("mie-autostart created root socket when invoked as root")

    # Check no system service unit installed anywhere
    for sys_svc_dir in (
        Path("/etc/systemd/system"),
        Path("/lib/systemd/system"),
        Path("/usr/lib/systemd/system"),
        Path("/etc/init.d"),
    ):
        if sys_svc_dir.is_dir():
            for root_s, dirs_s, files_s in os.walk(sys_svc_dir):
                for entry_name in [*dirs_s, *files_s]:
                    low_name = entry_name.lower()
                    if "dexmond" in low_name or low_name.startswith("mie"):
                        l5_errors.append(
                            f"system service entry found: {os.path.join(root_s, entry_name)}"
                        )

    record(
        tag("L-5"),
        "PASS" if not l5_errors else "FAIL",
        "no root mie-service running, mie-autostart refuses UID 0, no system service installed"
        if not l5_errors
        else "; ".join(l5_errors),
    )

    # ---- L-9 (mie-worker installed beside others, no extra rights, no test programs) -
    l9_errors: list[str] = []
    wkr_path = Path("/opt/dexmond-mie/mie-worker")
    if not wkr_path.is_file():
        l9_errors.append("missing /opt/dexmond-mie/mie-worker")
    else:
        st_wkr = os.lstat(wkr_path)
        wkr_mode = stat.S_IMODE(st_wkr.st_mode)
        if st_wkr.st_uid != 0 or st_wkr.st_gid != 0 or wkr_mode != 0o755:
            l9_errors.append(
                f"unexpected owner/mode on mie-worker: uid={st_wkr.st_uid} gid={st_wkr.st_gid} mode={oct(wkr_mode)}"
            )
        try:
            xattrs = os.listxattr(wkr_path)
        except OSError as exc:
            if exc.errno in (errno.ENOTSUP, errno.EOPNOTSUPP):
                xattrs = []
            else:
                raise
        extra_xattrs = [
            x
            for x in xattrs
            if x == "security.capability" or x.startswith("system.posix_acl")
        ]
        if extra_xattrs:
            l9_errors.append(f"unexpected extra capabilities/ACLs on mie-worker: {extra_xattrs}")
            # Diagnostic only (reviewer r-01, B-5110 (a1)): L-9 still fails; this shows where the ACL comes from.
            acl_paths = [str(wkr_path), "/opt/dexmond-mie", "/opt"]
            if shutil.which("getfacl"):
                for acl_path in acl_paths:
                    shown = subprocess.run(["getfacl", "-p", acl_path], capture_output=True, text=True)
                    print(f"--- getfacl -p {acl_path} (rc={shown.returncode}) ---\n"
                          f"{shown.stdout.rstrip()}{shown.stderr.rstrip()}\n--- end getfacl ---", flush=True)
            else:
                for acl_path in acl_paths:
                    for attr in ("system.posix_acl_access", "system.posix_acl_default"):
                        try:
                            raw = os.getxattr(acl_path, attr).hex()
                        except OSError as exc:
                            raw = f"absent ({errno.errorcode.get(exc.errno, exc.errno)})"
                        print(f"xattr {attr} of {acl_path}: {raw}", flush=True)

    # No ACL anywhere in the installed tree (reviewer r-01, B-5162): the postinst strips them all,
    # whatever default ACL /opt carries. Walked without following symlinks.
    acl_paths_found: list[str] = []
    checked = 0
    for dirpath, dirnames, filenames in os.walk("/opt/dexmond-mie", followlinks=False):
        for name in [None, *dirnames, *filenames]:
            p = dirpath if name is None else os.path.join(dirpath, name)  # a symlink is checked as the link itself
            checked += 1
            try:
                names = os.listxattr(p, follow_symlinks=False)
            except OSError as exc:
                if exc.errno in (errno.ENOTSUP, errno.EOPNOTSUPP):
                    names = []
                else:
                    raise
            if any(x.startswith("system.posix_acl") for x in names):
                acl_paths_found.append(p)
    print(f"L-9 ACL walk: {checked} entries under /opt/dexmond-mie, {len(acl_paths_found)} with an ACL", flush=True)
    if acl_paths_found:
        l9_errors.append(f"ACLs left in the installed tree: {acl_paths_found}")

    # The postinst never follows a symlink out of its tree: with
    # /opt/dexmond-mie replaced by a symlink to a scratch folder that carries an ACL, the postinst
    # must refuse, and the scratch folder's ACL must be unchanged. The real folder is put back after.
    with tempfile.TemporaryDirectory(prefix="mie-postinst-") as ctl_dir:
        subprocess.run(["dpkg-deb", "-e", str(deb_path), ctl_dir], check=True)
        postinst = Path(ctl_dir) / "postinst"
        scratch = "/var/tmp/mie-l9-postinst-scratch"
        aside = "/opt/dexmond-mie.l9-aside"
        sudo = [] if os.geteuid() == 0 else ["sudo", "-n"]
        run_root_cmd(["rm", "-rf", scratch])
        run_root_cmd(["mkdir", scratch])
        run_root_cmd(["setfacl", "-m", "u:nobody:rwx", scratch])
        acl_before = run_root_cmd(["getfacl", "-p", scratch]).stdout
        run_root_cmd(["mv", "/opt/dexmond-mie", aside])
        try:
            run_root_cmd(["ln", "-s", scratch, "/opt/dexmond-mie"])
            refused = subprocess.run([*sudo, "sh", str(postinst), "configure"], capture_output=True, text=True)
        finally:
            if os.path.islink("/opt/dexmond-mie"):
                run_root_cmd(["rm", "-f", "/opt/dexmond-mie"])
            run_root_cmd(["mv", aside, "/opt/dexmond-mie"])
        acl_after = run_root_cmd(["getfacl", "-p", scratch]).stdout
        run_root_cmd(["rm", "-rf", scratch])
        print(f"L-9 postinst symlink self-test: rc={refused.returncode} stderr={refused.stderr.strip()!r}; "
              f"scratch ACL unchanged={acl_before == acl_after}; real folder back={os.path.isdir('/opt/dexmond-mie') and not os.path.islink('/opt/dexmond-mie')}",
              flush=True)
        if refused.returncode == 0:
            l9_errors.append("postinst did not refuse /opt/dexmond-mie as a symlink")
        if acl_before != acl_after or "user:nobody:rwx" not in acl_before:
            l9_errors.append(f"postinst symlink self-test: scratch ACL changed or not set ({acl_before!r} -> {acl_after!r})")
        if not os.path.isdir("/opt/dexmond-mie") or os.path.islink("/opt/dexmond-mie"):
            l9_errors.append("postinst symlink self-test: /opt/dexmond-mie was not put back")

    if Path("/usr/bin/mie-worker").exists():
        l9_errors.append("/usr/bin/mie-worker should not exist")

    # The installed folder also holds the desktop sign-in launcher, accepted only at that exact path;
    # the stage and tar trees get no such exception.
    opt_ok, opt_detail = check_worker_and_no_forbidden_programs(
        Path("/opt/dexmond-mie"), "", installer_programs=LINUX_PACKAGE_PROGRAMS
    )
    if not opt_ok:
        l9_errors.append(opt_detail)

    # /usr/bin: only what this package put there (reviewer r-01, B-5110 (c)). Every entry that is new
    # since the install must be owned by dexmond-mie, and every program the package owns there must
    # be on the allowlist.
    owned = subprocess.run(["dpkg-query", "-L", "dexmond-mie"], check=True, capture_output=True, text=True)
    owned_usr_bin = sorted(
        ln.strip() for ln in owned.stdout.splitlines() if ln.strip().startswith("/usr/bin/") and ln.strip() != "/usr/bin/"
    )
    new_in_usr_bin = sorted(usr_bin_after - usr_bin_before)
    not_owned = [name for name in new_in_usr_bin if f"/usr/bin/{name}" not in owned_usr_bin]
    if not_owned:
        l9_errors.append(f"new entries in /usr/bin not owned by dexmond-mie: {not_owned}")
    owned_not_allowed = [
        p for p in owned_usr_bin if is_program(Path(p)) and not is_allowed_program(Path(p))
    ]
    if owned_not_allowed:
        l9_errors.append(f"programs outside the allowlist installed by dexmond-mie in /usr/bin: {owned_not_allowed}")
    print(f"L-9 /usr/bin: new entries {new_in_usr_bin}; owned by dexmond-mie {owned_usr_bin}", flush=True)

    with tempfile.TemporaryDirectory(prefix="mie-forbid-selftest-") as tmp_forbid:
        tp = Path(tmp_forbid)
        (tp / "mie-worker").write_bytes(b"\x7fELF")
        for bad_name in ("mie-worker-testhooks", "mie-worker-run", "mie-sandbox-testchild", "mie-wvt-rights-probe",
                         "anything-else"):
            bf = tp / bad_name
            bf.write_bytes(b"\x7fELF")
            det_ok, _ = check_worker_and_no_forbidden_programs(tp, "")
            bf.unlink()
            if det_ok:
                l9_errors.append(f"detector failed to catch {bad_name}")
        # The launcher exception is exact: accepted at the top of an installed tree only.
        (tp / "sub").mkdir()
        for case, rel, installer_programs, want_ok in (
            ("installed tree, top level", "mie-autostart", LINUX_PACKAGE_PROGRAMS, True),
            ("stage or tar tree (no exception)", "mie-autostart", (), False),
            ("another name", "mie-autostarter", LINUX_PACKAGE_PROGRAMS, False),
            ("in a subfolder", "sub/mie-autostart", LINUX_PACKAGE_PROGRAMS, False),
        ):
            case_file = tp / rel
            case_file.write_bytes(b"\x7fELF")
            det_ok, det_detail = check_worker_and_no_forbidden_programs(
                tp, "", installer_programs=installer_programs
            )
            case_file.unlink()
            print(f"L-9 launcher self-test, {case}: {rel} -> {'accepted' if det_ok else 'refused'}", flush=True)
            if det_ok != want_ok:
                l9_errors.append(f"launcher exception self-test wrong for {case} ({rel}): {det_detail}")

    record(
        tag("L-9"),
        "PASS" if not l9_errors else "FAIL",
        f"mie-worker at /opt/dexmond-mie/mie-worker (0:0 mode 0o755, no extra rights/caps); {opt_detail}"
        if not l9_errors
        else "; ".join(l9_errors),
    )

    # ---- L-6 -------------------------------------------------------------------------
    home_data_dir.mkdir(parents=True, exist_ok=True)
    home_marker = home_data_dir / "user-keep.json"
    home_marker.write_text('{"keep": true}\n', encoding="utf-8")

    run_root_cmd(["dpkg", "--purge", "dexmond-mie"])
    after_purge = snapshot_system_tree()

    leftover_outside_dpkg = [
        p for p in sorted(after_purge - before) if not is_dpkg_db_path(p)
    ]
    dpkg_info_leftovers = sorted(str(p) for p in Path("/var/lib/dpkg/info").glob("dexmond-mie*"))
    pkg_query = subprocess.run(
        ["dpkg-query", "-W", "dexmond-mie"], capture_output=True, text=True
    )
    home_kept = home_marker.is_file()
    shutil.rmtree(home_data_dir, ignore_errors=True)

    l6_ok = (
        not leftover_outside_dpkg
        and not dpkg_info_leftovers
        and pkg_query.returncode != 0
        and home_kept
    )
    record(
        tag("L-6"),
        "PASS" if l6_ok else "FAIL",
        f"leftovers={leftover_outside_dpkg} dpkg_info={dpkg_info_leftovers} home_userdata_untouched={home_kept}",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Linux packaging acceptance tests L-1..L-8")
    parser.add_argument("--pkg-meta", default="build-pkg/out/linux-pkg-metadata.json")
    parser.add_argument("--stage-manifest", default="build-pkg/stage-manifest.json")
    parser.add_argument("--debian-container", default=None, help="Path to .deb for Debian 13 container checks")
    parser.add_argument("--user-smoke", nargs=2, default=None, metavar=("MIE", "SERVICE"))
    args = parser.parse_args()

    if args.user_smoke:
        ok, detail = run_normal_user_smoke(Path(args.user_smoke[0]), Path(args.user_smoke[1]))
        print(detail)
        return 0 if ok else 1

    if args.debian_container:
        verify_deb_lifecycle(Path(args.debian_container).resolve(), prefix="debian13:")
        failed = [cid for cid, st, _ in results if st == "FAIL"]
        return 1 if failed else 0

    pkg_meta = json.loads(Path(args.pkg_meta).read_text(encoding="utf-8"))
    stage_manifest = json.loads(Path(args.stage_manifest).read_text(encoding="utf-8"))
    deb_path = Path(pkg_meta["deb_path"]).resolve()
    tar_path = Path(pkg_meta["tar_path"]).resolve()
    sha256sums_path = Path(pkg_meta["sha256sums_path"]).resolve()
    stage_dir = Path(stage_manifest["stage_dir"]).resolve()
    version = pkg_meta["version"]
    short_sha = pkg_meta["short_sha"]

    # ---- L-1 -------------------------------------------------------------------------
    chk_sha = subprocess.run(
        ["sha256sum", "-c", sha256sums_path.name],
        cwd=str(sha256sums_path.parent),
        capture_output=True,
        text=True,
    )
    l1_ok = (
        deb_path.is_file()
        and tar_path.is_file()
        and version in deb_path.name
        and short_sha in deb_path.name
        and "UNSIGNED" in deb_path.name
        and version in tar_path.name
        and short_sha in tar_path.name
        and "UNSIGNED" in tar_path.name
        and chk_sha.returncode == 0
    )
    record(
        "L-1",
        "PASS" if l1_ok else "FAIL",
        f"deb={deb_path.name}, tar={tar_path.name}; sha256sum: {chk_sha.stdout.strip().replace(chr(10), '; ')}",
    )

    # ---- L-2 -------------------------------------------------------------------------
    # First print full raw lintian output to the CI log for complete auditability.
    raw_lintian = subprocess.run(
        ["lintian", "--tag-display-limit", "0", str(deb_path)],
        capture_output=True,
        text=True,
    )
    print("--- lintian raw output ---", flush=True)
    if raw_lintian.stdout:
        print(raw_lintian.stdout.rstrip(), flush=True)
    if raw_lintian.stderr:
        print(raw_lintian.stderr.rstrip(), flush=True)
    print("--- end lintian raw output ---", flush=True)

    # Suppress ONLY the Debian-archive-only tags directly caused by the brief's layout
    # and pinned-vcpkg static linking rules (/opt/dexmond-mie/ in Req 4, no /usr/share/doc
    # in L-3, and static vcpkg libraries in mie-worker per pins.json).
    lintian_res = subprocess.run(
        [
            "lintian",
            "--tag-display-limit",
            "0",
            "--suppress-tags",
            "dir-or-file-in-opt,no-copyright-file,no-changelog,embedded-library",
            str(deb_path),
        ],
        capture_output=True,
        text=True,
    )
    errors_lines = [
        ln for ln in lintian_res.stdout.splitlines() if ln.startswith("E:")
    ]
    warnings_lines = [
        ln for ln in lintian_res.stdout.splitlines() if ln.startswith("W:")
    ]
    l2_ok = lintian_res.returncode == 0 and not errors_lines
    record(
        "L-2",
        "PASS" if l2_ok else "FAIL",
        f"errors={len(errors_lines)} warnings={len(warnings_lines)} ({warnings_lines})",
    )

    # ---- L-3, L-4, L-5, L-6 on ubuntu-latest -----------------------------------------
    verify_deb_lifecycle(deb_path)

    # ---- L-7 -------------------------------------------------------------------------
    with tempfile.TemporaryDirectory(prefix="mie-tar-l7-") as tmp:
        with tarfile.open(tar_path, "r:gz") as tf:
            tf.extractall(tmp, filter="data")
        roots = [p for p in Path(tmp).iterdir() if p.is_dir()]
        if len(roots) != 1:
            record("L-7", "FAIL", f"expected 1 top directory in tar.gz, got {roots}")
        else:
            unpacked = roots[0]
            tar_wkr_ok, tar_wkr_detail = check_worker_and_no_forbidden_programs(unpacked, "")
            stg_wkr_ok, stg_wkr_detail = check_worker_and_no_forbidden_programs(stage_dir, "")
            l7_ok, l7_detail = run_normal_user_smoke(
                unpacked / "mie", unpacked / "mie-service"
            )
            all_l7_ok = tar_wkr_ok and stg_wkr_ok and l7_ok
            record(
                "L-7",
                "PASS" if all_l7_ok else "FAIL",
                f"unpacked={unpacked.name}: {l7_detail}; {tar_wkr_detail}; {stg_wkr_detail}",
            )

    # ---- L-8 -------------------------------------------------------------------------
    lic_ok, lic_detail = check_licenses_and_notices(stage_dir)
    deb_desc = subprocess.run(
        ["dpkg-deb", "-f", str(deb_path), "Description"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    word_ok, word_detail = check_wording(
        "linux",
        stage_dir / "README.txt",
        debian_control_description=deb_desc,
    )
    build_log_text = Path(pkg_meta["log_file"]).read_text(encoding="utf-8")
    gpg_env = os.environ.get("MIE_LINUX_GPG_KEY_ID", "").strip()
    skip_logged = "SIGNING SKIPPED:" in build_log_text
    desc_has_banner = "UNSIGNED" in deb_desc
    pinned_trust: list[str] = []
    created_keys = find_created_keys_or_signatures(
        [stage_dir, deb_path.parent, Path("build-pkg/linux-work")], pinned_trust
    )
    trust_selftest_ok, trust_selftest = pinned_trust_data_self_test(
        stage_dir / "data" / "trust" / "authenticode_roots.pem"
    )
    sign_ok = (not gpg_env) and skip_logged and desc_has_banner and (not created_keys) and trust_selftest_ok

    l8_ok = lic_ok and word_ok and sign_ok
    record(
        "L-8",
        "PASS" if l8_ok else "FAIL",
        f"licences={lic_ok} ({lic_detail}); wording={word_ok} ({word_detail}); "
        f"signing_skip={sign_ok} (banner_in_desc={desc_has_banner}, created_keys={created_keys}, "
        f"pinned trust data, not created: {pinned_trust}; exception self-test={trust_selftest_ok} ({trust_selftest}))",
    )

    # ---- WITH_UI=ON status -----------------------------------------------------------
    if stage_manifest.get("with_ui"):
        ui_errors: list[str] = []
        for rel in (
            "mie-ui",
            "qt.conf",
            "plugins/platforms/libqxcb.so",
            "licenses/LGPL-3.0.txt",
            "licenses/GPL-3.0.txt",
            "licenses/QT-LGPL-NOTICE.txt",
            "licenses/QT-SOURCE-OFFER.txt",
            "licenses/qtbase-LICENSE.txt",
        ):
            if not (stage_dir / rel).is_file():
                ui_errors.append(f"missing {rel} in stage_dir")
        staged_qt_libs = sorted((stage_dir / "lib").glob("libQt6*.so*")) if (stage_dir / "lib").is_dir() else []
        if len(staged_qt_libs) < 3:
            ui_errors.append(f"expected dynamic libQt6 shared libs in stage_dir/lib, found {[p.name for p in staged_qt_libs]}")
        staged_sha_file = sha256sums_path.parent / "STAGED_SHA256SUMS"
        if not staged_sha_file.is_file() or "libQt6Core" not in staged_sha_file.read_text(encoding="ascii"):
            ui_errors.append("STAGED_SHA256SUMS missing or lacks Qt6 shared library checksums")
        record(
            "WITH_UI=ON",
            "PASS" if not ui_errors else "FAIL",
            f"mie-ui + {len(staged_qt_libs)} Qt6 shared libs + LGPL notices + STAGED_SHA256SUMS verified"
            if not ui_errors
            else "; ".join(ui_errors),
        )
    else:
        record(
            "WITH_UI=ON",
            "NOT RUN",
            "built with WITH_UI=OFF",
        )

    failed = [cid for cid, st, _ in results if st == "FAIL"]
    passed = [cid for cid, st, _ in results if st == "PASS"]
    not_run = [cid for cid, st, _ in results if st == "NOT RUN"]
    print(
        f"\nSUMMARY (Ubuntu): {len(passed) + len(failed)} ran, "
        f"{len(passed)} passed, {len(failed)} failed, {len(not_run)} not run",
        flush=True,
    )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
