#!/usr/bin/env python3
"""Shared verification helpers for Dexmond MIE packaging acceptance tests.

Implements the cross-platform checks used by both Windows (P-7, P-8, P-9)
and Linux (L-8):
  - Third-party licences & THIRD-PARTY-NOTICES.txt against engine/third_party/pins.json
  - Qt LGPL draft files presence and "DRAFT, not legal text" header check
  - Wording check (zero forbidden words; exact fixed sentences present)
  - Signing placeholder skip log & absence of keys/certificates/signatures
"""
from __future__ import annotations

import hashlib
import json
import re
import tempfile
from pathlib import Path
from typing import Iterable

PACKAGING_DIR = Path(__file__).resolve().parent
ENGINE_DIR = PACKAGING_DIR.parent
REPO_ROOT = ENGINE_DIR.parent
PINS_PATH = ENGINE_DIR / "third_party" / "pins.json"
WORDING_PATH = PACKAGING_DIR / "wording.json"
ISS_PATH = PACKAGING_DIR / "windows" / "mie.iss"
LEGAL_DIR = PACKAGING_DIR / "legal"

# The owner's reputation option A (B-4588): v1 ships the reference data/reputation.json
# unchanged (233 bytes: two EICAR hashes, no trusted hash). Staging and both package tests
# require exactly this file; a different list needs a new decision, not a new hash here.
APPROVED_REPUTATION_SHA256 = "9bc5eb4e0f46bde371483ef3499fd082e3ab17b928f77eb41d68ca047f782a49"
# The owner's decision B-4721: the publisher cap uses the reference's config/trusted_publishers.json
# UNCHANGED (2,050 bytes), and the shipped root store trust/authenticode_roots.pem (6,228 bytes;
# its content goes to the owner for a look before release). Hashes measured by the reviewer at 8fe5f73.
APPROVED_TRUSTED_PUBLISHERS_SHA256 = "b87eb40d20994664ba3e1e183cc2b887a6796c939880dac6e7e3e744bc49146d"
APPROVED_ROOTS_SHA256 = "40c07c7ab0184abd9e41b20cc467eb095d1486112c3fa2c6073011475c06e340"
APPROVED_DATA_SHA256 = {
    "reputation.json": APPROVED_REPUTATION_SHA256,
    "trusted_publishers.json": APPROVED_TRUSTED_PUBLISHERS_SHA256,
    "trust/authenticode_roots.pem": APPROVED_ROOTS_SHA256,
}

def own_files_line(scan_lines: list[dict]) -> tuple[bool, str]:
    """The reviewer's line for MIE's own files (gates file §21.1, A-2's flag line): never MALICIOUS,
    never MEDIUM or above. Every LOW (and every file not fully scanned) is listed with its findings.
    `scan_lines` are `mie --json scan` lines."""
    too_high, listed, unanswered = [], [], []
    scanned = 0
    for line in scan_lines:
        result = line.get("result")
        if not isinstance(result, dict):
            # D2-S1: refused, or the service not asked: nothing was judged, so the line cannot pass.
            unanswered.append(f"{line.get('path')}: {line.get('label')}")
            continue
        scanned += 1 if result.get("state") == "scanned" else 0
        score = result.get("score") or 0
        verdict = str(result.get("verdict") or "")
        categories = sorted({f.get("category") for f in result.get("findings", [])})
        entry = f"{line.get('path')}: {line.get('label')} {categories}"
        if verdict.startswith("MALICIOUS") or score >= 30:
            too_high.append(entry)
        elif score > 0 or result.get("state") != "scanned":
            listed.append(entry)
    ok = bool(scan_lines) and not too_high and not unanswered and scanned > 0
    return ok, (f"{len(scan_lines)} files, {scanned} scanned; MEDIUM or above: {too_high}; without an answer: "
                f"{unanswered}; LOW or not fully scanned (listed): {listed}")


EXPECTED_FIXED_SENTENCES = {
    "what_it_does": (
        "Dexmond MIE checks files and reports what it finds. "
        "It has not been tested against real malware."
    ),
    "account_boundary": (
        "Other user accounts on this computer cannot control MIE. "
        "Programs that run under your own account can."
    ),
    "linux_scope": (
        "This version does not judge Linux programs. "
        "It checks Windows programs, scripts, documents and archives."
    ),
    "scan_scope": (
        "MIE scans the files and folders you ask it to scan, each file in a separate program. "
        "It does not watch folders and does not scan anything on its own."
    ),
}

FORBIDDEN_PATTERNS = [
    (r"\bantivirus\b", "antivirus"),
    (r"\banti-virus\b", "anti-virus"),
    (r"\bprotected\b", "protected"),
    (r"\bprotection\b", "protection"),
    (r"\breal-time\b", "real-time"),
    (r"\brealtime\b", "realtime"),
    (r"\breal\s+time\b", "real time"),
    (r"100%", "100%"),
    (r"\bsecure\b", "secure"),
    (r"\bsafe\b", "safe"),
    (r"may\s+not\s+reverse\s+engineer", "may not reverse engineer"),
    (r"do\s+not\s+reverse\s+engineer", "do not reverse engineer"),
    (r"no\s+reverse\s+engineering", "no reverse engineering"),
    (
        r"\b\d+(?:\.\d+)?\s*(?:mb/s|gb/s|kb/s|mib/s|files/s|files\s+per\s+second|"
        r"milliseconds|\bms\b|mb\s+of\s+ram|gb\s+of\s+ram|megabytes\s+of\s+memory)\b",
        "speed/memory figure",
    ),
]

FORBIDDEN_KEY_OR_SIG_SUFFIXES = {
    ".pfx",
    ".p12",
    ".pem",
    ".key",
    ".jks",
    ".keystore",
    ".cer",
    ".crt",
    ".asc",
    ".sig",
    ".gpg",
}

# The ONLY programs a package may contain (reviewer r-01, MV-2): an allowlist, so a test program
# added later (e.g. mie-wvt-rights-probe, which changes a certificate store) can never slip through
# a list of forbidden names. Libraries and data files are not programs.
ALLOWED_PROGRAMS = ("mie-service", "mie", "mie-worker", "mie-ui")

# Programs the Windows installer itself writes into the INSTALLED folder, by exact path relative to
# that folder: Inno Setup's uninstaller (mie.iss uses {uninstallexe}; P-6 and the uninstall steps run
# it). Allowed only in the installed tree and only at this exact path; never in a staged tree.
WINDOWS_INSTALLER_PROGRAMS = ("unins000.exe",)

# Programs the Linux .deb installs into /opt/dexmond-mie besides the allowlist, by exact path relative
# to that folder: the desktop sign-in launcher (build_linux_packages.py; L-3 requires it, L-5 tests
# that it refuses UID 0). Allowed only in the INSTALLED /opt/dexmond-mie tree, never in a staged or
# unpacked tar tree.
LINUX_PACKAGE_PROGRAMS = ("mie-autostart",)


def is_program(path: Path) -> bool:
    """A Windows .exe, or on Linux an ELF file or a file with an execute bit, that is not a shared
    library (*.so, *.so.N)."""
    name = path.name.lower()
    if not path.is_file() or path.is_symlink():
        return False
    if name.endswith(".exe"):
        return True
    if name.endswith((".dll", ".pdb", ".so")) or ".so." in name:  # libraries and debug files
        return False
    try:
        with open(path, "rb") as f:
            elf = f.read(4) == b"\x7fELF"
    except OSError:
        elf = False
    return elf or bool(path.stat().st_mode & 0o111)


def is_allowed_program(path: Path) -> bool:
    name = path.name.lower()
    stem = name[:-4] if name.endswith(".exe") else name
    return stem in ALLOWED_PROGRAMS


def check_worker_and_no_forbidden_programs(
    tree_dir: Path, exe_suffix: str, require_worker: bool = True, installer_programs: tuple[str, ...] = ()
) -> tuple[bool, str]:
    """Verify `mie-worker` exists (when required) and every program in the tree is on the allowlist.

    `installer_programs`: exact paths relative to `tree_dir` (compared case-insensitively) of programs
    the installer itself writes there; only those exact paths are accepted besides the allowlist."""
    installer_paths = {p.lower() for p in installer_programs}
    errors: list[str] = []
    worker_name = f"mie-worker{exe_suffix}"
    if require_worker:
        worker_path = tree_dir / worker_name
        if not worker_path.is_file() or worker_path.stat().st_size == 0:
            errors.append(f"missing or empty {worker_name} in {tree_dir}")

    unexpected: list[str] = []
    if tree_dir.is_dir():
        for p in sorted(tree_dir.rglob("*")):
            relative = p.relative_to(tree_dir).as_posix()
            if is_program(p) and not is_allowed_program(p) and relative.lower() not in installer_paths:
                unexpected.append(relative)
    if unexpected:
        errors.append(f"programs outside the allowlist {list(ALLOWED_PROGRAMS)} found in {tree_dir}: {unexpected}")

    if errors:
        return False, "; ".join(errors)
    return (
        True,
        f"{worker_name if require_worker else 'tree'} verified in {tree_dir.name}; "
        f"every program is one of {list(ALLOWED_PROGRAMS)}",
    )


def check_licenses_and_notices(stage_dir: Path) -> tuple[bool, str]:
    """Verify P-7 / L-8(licences): licenses/ texts + THIRD-PARTY-NOTICES.txt + DRAFT legal files."""
    errors: list[str] = []
    pins = json.loads(PINS_PATH.read_text(encoding="utf-8"))
    licenses_dir = stage_dir / "licenses"
    if not licenses_dir.is_dir():
        return False, f"missing licenses directory: {licenses_dir}"

    notices_file = licenses_dir / "THIRD-PARTY-NOTICES.txt"
    if not notices_file.is_file():
        return False, f"missing {notices_file}"
    notices_text = notices_file.read_text(encoding="utf-8")

    for name, meta in pins["libraries"].items():
        if not meta.get("shipped", True):
            continue
        lic_file = licenses_dir / f"{name}-LICENSE.txt"
        if not lic_file.is_file() or lic_file.stat().st_size < 100:
            errors.append(f"missing or empty licence text for {name}: {lic_file}")
        expected_version = meta["expected_version"]
        expected_commit = meta["expected_commit"]
        if name not in notices_text:
            errors.append(f"THIRD-PARTY-NOTICES.txt missing library name {name}")
        if expected_version not in notices_text:
            errors.append(
                f"THIRD-PARTY-NOTICES.txt missing version {expected_version} for {name}"
            )
        if expected_commit not in notices_text:
            errors.append(
                f"THIRD-PARTY-NOTICES.txt missing commit {expected_commit} for {name}"
            )
        if f"licenses/{name}-LICENSE.txt" not in notices_text:
            errors.append(
                f"THIRD-PARTY-NOTICES.txt missing licence path for {name}"
            )

    # Also verify the 4 prepared Qt LGPL duty files exist in engine/packaging/legal/
    # and carry "DRAFT, not legal text" on line 1.
    for fname in (
        "LGPL-3.0.txt",
        "GPL-3.0.txt",
        "QT-LGPL-NOTICE.txt",
        "QT-SOURCE-OFFER.txt",
    ):
        fpath = LEGAL_DIR / fname
        if not fpath.is_file():
            errors.append(f"missing prepared Qt legal file {fpath}")
            continue
        first_line = fpath.read_text(encoding="utf-8").splitlines()[0].strip()
        if first_line != "DRAFT, not legal text":
            errors.append(
                f"{fname} first line is {first_line!r}, expected 'DRAFT, not legal text'"
            )

    if errors:
        return False, "; ".join(errors)
    return (
        True,
        "all shipped third-party licences and THIRD-PARTY-NOTICES.txt match pins.json; "
        "Qt LGPL draft files verified",
    )


def find_forbidden_words(text: str, label: str) -> list[str]:
    found: list[str] = []
    for pattern, desc in FORBIDDEN_PATTERNS:
        m = re.search(pattern, text, flags=re.IGNORECASE)
        if m:
            found.append(f"{label} contains forbidden term {desc!r} ({m.group(0)!r})")
    return found


def check_wording(
    platform_kind: str,
    readme_path: Path,
    extra_texts: Iterable[tuple[str, str]] = (),
    debian_control_description: str | None = None,
) -> tuple[bool, str]:
    """Verify P-8 / L-8(wording): wording.json, mie.iss, README.txt, and installer/deb texts."""
    errors: list[str] = []

    raw_wording = WORDING_PATH.read_text(encoding="utf-8")
    wording = json.loads(raw_wording)
    iss_text = ISS_PATH.read_text(encoding="utf-8")
    readme_text = readme_path.read_text(encoding="utf-8")

    errors.extend(find_forbidden_words(raw_wording, "wording.json"))
    errors.extend(find_forbidden_words(iss_text, "windows/mie.iss"))
    errors.extend(find_forbidden_words(readme_text, str(readme_path.name)))

    for label, content in extra_texts:
        errors.extend(find_forbidden_words(content, label))

    # Check exact character-for-character fixed sentences in wording.json
    fs = wording.get("fixed_sentences", {})
    for key, expected in EXPECTED_FIXED_SENTENCES.items():
        actual = fs.get(key)
        if actual != expected:
            errors.append(
                f"wording.json fixed_sentences[{key!r}] != expected ({actual!r} != {expected!r})"
            )

    # Check README.txt sentences
    for key in ("what_it_does", "account_boundary", "scan_scope"):
        if EXPECTED_FIXED_SENTENCES[key] not in readme_text:
            errors.append(f"README.txt missing exact sentence {key!r}")

    if platform_kind == "linux":
        if EXPECTED_FIXED_SENTENCES["linux_scope"] not in readme_text:
            errors.append("Linux README.txt missing exact linux_scope sentence")
        if wording["linux"]["acl_note"] not in readme_text:
            errors.append("Linux README.txt missing the acl_note sentence (the .deb removes ACLs from its own tree)")
    elif platform_kind == "windows":
        if EXPECTED_FIXED_SENTENCES["linux_scope"] in readme_text:
            errors.append("Windows README.txt unexpectedly contains Linux-only sentence")

    if debian_control_description is not None:
        errors.extend(find_forbidden_words(debian_control_description, "DEBIAN/control Description"))
        normalized_desc = " ".join(debian_control_description.split())
        for key in ("what_it_does", "account_boundary", "linux_scope", "scan_scope"):
            if EXPECTED_FIXED_SENTENCES[key] not in normalized_desc:
                errors.append(f"DEBIAN/control Description missing exact sentence {key!r}")

    if errors:
        return False, "; ".join(errors)
    return True, "no forbidden words found; all fixed sentences match character-for-character"


PINNED_TRUST_DATA_PARTS = ("data", "trust", "authenticode_roots.pem")


def pinned_trust_data_sha256(p: Path) -> str | None:
    """The SHA-256 of `p` if it is the cap's pinned root store, which is shipped data and not created by
    the build: exactly data/trust/authenticode_roots.pem directly under a program root (a stage or install
    folder holding mie-service or mie-service.exe), with exactly APPROVED_ROOTS_SHA256. Otherwise None."""
    if tuple(p.parts[-3:]) != PINNED_TRUST_DATA_PARTS:
        return None
    program_root = p.parent.parent.parent
    if not ((program_root / "mie-service").is_file() or (program_root / "mie-service.exe").is_file()):
        return None
    digest = hashlib.sha256(p.read_bytes()).hexdigest()
    return digest if digest == APPROVED_ROOTS_SHA256 else None


def find_created_keys_or_signatures(roots: Iterable[Path], pinned: list[str] | None = None) -> list[str]:
    """Scan build/stage/output folders to ensure no cert, key or signature file was created. The cap's
    pinned root store (pinned_trust_data_sha256) is the only exception; each one found is added to
    `pinned` as "<path> sha256 <hash>" so the caller names it."""
    bad: list[str] = []
    for root in roots:
        if not root.exists():
            continue
        for p in root.rglob("*"):
            if not p.is_file():
                continue
            if p.suffix.lower() in FORBIDDEN_KEY_OR_SIG_SUFFIXES:
                digest = pinned_trust_data_sha256(p)
                if digest is not None:
                    if pinned is not None:
                        pinned.append(f"{p} sha256 {digest}")
                    continue
                bad.append(str(p))
    return bad


def pinned_trust_data_self_test(real_file: Path) -> tuple[bool, str]:
    """The exception accepts the pinned root store at its place and nothing else. Uses copies of the
    staged file in a scratch folder: accepted at data/trust/ under a program root; refused under another
    name, as another .pem at that path, with one byte changed, and in a folder that is no program root."""
    with tempfile.TemporaryDirectory(prefix="mie-trust-selftest-") as scratch:
        base = Path(scratch)
        data = real_file.read_bytes()

        def tree(name: str, program: bool, rel: tuple[str, ...], content: bytes) -> Path:
            root = base / name
            target = root.joinpath(*rel)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
            if program:
                (root / "mie-service").write_bytes(b"placeholder")
            return root

        changed = bytearray(data)
        changed[len(changed) // 2] ^= 0x01
        cases = [
            ("pinned file at its place", tree("ok", True, PINNED_TRUST_DATA_PARTS, data), True),
            ("same bytes under another name",
             tree("renamed", True, ("data", "trust", "other_roots.pem"), data), False),
            ("another .pem at that path", tree("other", True, PINNED_TRUST_DATA_PARTS, b"not the pinned roots\n"), False),
            ("that path with one byte changed", tree("changed", True, PINNED_TRUST_DATA_PARTS, bytes(changed)), False),
            ("right bytes, not under a program root",
             tree("noprogram", False, PINNED_TRUST_DATA_PARTS, data), False),
        ]
        results: list[str] = []
        ok = True
        for label, root, accepted in cases:
            pinned: list[str] = []
            bad = find_created_keys_or_signatures([root], pinned)
            got = (not bad) and len(pinned) == 1
            ok = ok and (got == accepted)
            results.append(f"{label}: {'accepted' if got else 'refused'}")
    return ok, "; ".join(results)
