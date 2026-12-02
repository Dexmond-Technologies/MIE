#!/usr/bin/env python3
"""The publisher cap through the INSTALLED release programs on Windows (cap step 2; reviewer's
2-A2, 2-A3, D-24; B-4742, B-4748). Called by test_windows_pkg.py while the installed service runs.

Inputs are real Microsoft programs with an EMBEDDED signature found on this machine (Windows
Defender, PowerShell, dotnet, System32; at most 1,500 files looked at, each up to 4 MiB), copied into
a temporary folder; the originals are only read. Nothing leaves the machine. The cap is judged with
the shipped data: the pinned root store and the unchanged trusted-publisher list.

Cases (each PASS, FAIL or NOT RUN; NOT RUN is never a pass):
  P-11a  up to 50 files: the installed worker's cap equals the in-process baseline's for every file,
         and at least one file is capped (else NOT SHOWN, never PASS: reviewer's P-11a-C1)
         (mie-signature-probe "shipped", empty path, same commit, built after the installer and never
         packaged); per file the worker's wall time and peak memory are printed
  P-11b  an unsigned program (the installed, unsigned mie.exe) gets no cap
  P-11c  a capped program with one byte changed in its signed range gets no cap
  P-11d  its leaf certificate in LocalMachine\\Disallowed: no cap; in CurrentUser\\Disallowed only:
         still capped, which is stated as "not honoured" (R-REV (d)); both removed afterwards
  P-11e  D-24: a zip holding a capped program: the member is NOT capped on Windows
  P-11f  the service states how the check works, revocation included
"""
from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
import tempfile
import zipfile
from pathlib import Path

SEARCH_ROOTS = [
    Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Windows Defender",
    Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "PowerShell",
    Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "dotnet",
    Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32",
]
MAX_LOOKED_AT = 1500
MAX_BYTES = 4 * 1024 * 1024
MAX_FILES = 50


def embedded_signature(path: Path) -> bool:
    """True if the file is a PE whose certificate-table directory entry is not empty."""
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
        if head[:2] != b"MZ" or len(head) < 0x40:
            return False
        pe = struct.unpack_from("<I", head, 0x3C)[0]
        if pe + 24 > len(head) or head[pe:pe + 4] != b"PE\0\0":
            return False
        optional = pe + 24
        magic = struct.unpack_from("<H", head, optional)[0]
        directories = optional + (96 if magic == 0x10B else 112 if magic == 0x20B else -1)
        if directories < optional or directories + 5 * 8 > len(head):
            return False
        offset, size = struct.unpack_from("<II", head, directories + 4 * 8)
        return offset > 0 and size > 0
    except OSError:
        return False


def find_signed(limit: int = MAX_FILES) -> list[Path]:
    found: list[Path] = []
    looked = 0
    for root in SEARCH_ROOTS:
        if not root.is_dir():
            continue
        for dirpath, _dirs, files in os.walk(root):
            for name in sorted(files):
                if not name.lower().endswith((".exe", ".dll")):
                    continue
                path = Path(dirpath) / name
                looked += 1
                try:
                    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_BYTES:
                        continue
                except OSError:
                    continue
                if embedded_signature(path):
                    found.append(path)
                if len(found) >= limit or looked >= MAX_LOOKED_AT:
                    return found
    return found


def scan(mie_exe: Path, target: Path, env: dict[str, str]) -> list[dict]:
    done = subprocess.run([str(mie_exe), "--json", "scan", str(target)], capture_output=True, text=True,
                          env=env, timeout=1800)
    return [json.loads(line) for line in done.stdout.splitlines() if line.strip()]


def capped(line: dict) -> bool:
    result = line.get("result") or {}
    return any(f.get("category") == "signature_cap" for f in result.get("findings", []))


def run_powershell(script: str) -> subprocess.CompletedProcess:
    # PowerShell 7, as P-9 and P-10 use. Windows PowerShell 5.1 started from the workflow's pwsh step
    # could not load Get-AuthenticodeSignature (CouldNotAutoloadMatchingModule, engine-pkg on 48ccbd2).
    return subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", script],
                          capture_output=True, text=True, timeout=120)


def run_cap_cases(mie_exe: Path, probe_exe: Path | None, repo: Path, roots_sha256: str,
                  env: dict[str, str]) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []
    tmp = Path(tempfile.mkdtemp(prefix="mie-cap-"))
    try:
        signed = find_signed()
        files = tmp / "signed"
        files.mkdir()
        for index, source in enumerate(signed):
            shutil.copyfile(source, files / f"{index:02d}-{source.name}")
        print(f"cap cases: {len(signed)} embedded-signed programs found and copied", flush=True)

        # ---- P-11a: the installed worker against the in-process baseline ----------------
        worker = {Path(line["path"]).name: line for line in scan(mie_exe, files, env)} if signed else {}
        baseline: dict[str, bool] = {}
        if probe_exe is not None and probe_exe.is_file() and signed:
            done = subprocess.run([str(probe_exe), str(repo / "trust" / "authenticode_roots.pem"), roots_sha256,
                                   str(repo / "config" / "trusted_publishers.json"), str(files), "shipped"],
                                  capture_output=True, text=True, timeout=1800)
            for line in done.stdout.splitlines():
                record = json.loads(line) if line.strip() else {}
                if "file" in record:
                    baseline[record["file"]] = (record.get("status") == "valid" and record.get("publisher_allowed") is True
                                                and record.get("second_check") is True)
        differ = []
        capped_names = []
        for name in sorted(worker):
            got = capped(worker[name])
            want = baseline.get(name)
            measured = worker[name].get("measured") or {}
            print(f"P-11a {name}: worker cap {got}, baseline {want}; worker_run_ms {measured.get('worker_run_ms')}, "
                  f"total_ms {measured.get('total_ms')}, peak_memory_bytes {measured.get('peak_memory_bytes')}",
                  flush=True)
            # Diagnostic only (no verdict changes): MIE's verdict, score and findings for this signed program.
            result = worker[name].get("result") if isinstance(worker[name].get("result"), dict) else {}
            print(f"P-11a {name}: verdict {result.get('verdict')!r} score {result.get('score')} findings "
                  + json.dumps([[f.get("category"), f.get("weight"), f.get("description")]
                                for f in result.get("findings", [])]), flush=True)
            if got:
                capped_names.append(name)
            if want is None or got != want:
                differ.append(name)
        # Diagnostic only: how many of these signed system programs MIE puts at MEDIUM or above (score 30 or
        # MALICIOUS, the own-files line's test), and the findings those files carry, counted by category.
        high = {n: line["result"] for n, line in worker.items()
                if isinstance(line.get("result"), dict)
                and (str(line["result"].get("verdict") or "").startswith("MALICIOUS")
                     or (line["result"].get("score") or 0) >= 30)}
        causes: dict[str, int] = {}
        for result in high.values():
            for category in sorted({f.get("category") for f in result.get("findings", [])}):
                causes[category] = causes.get(category, 0) + 1
        print(f"P-11a summary: {len(worker)} signed programs scanned; {len(high)} at MEDIUM or above: "
              f"{sorted(high)}; files per finding category among them: {dict(sorted(causes.items()))}", flush=True)
        if not signed or not baseline:
            out.append(("P-11a", "NOT RUN", f"signed programs found {len(signed)}, baseline answers {len(baseline)}"))
        elif not capped_names and not differ:
            # P-11a-C1: worker and baseline are the same code; if neither caps anything (for
            # example an empty digest field), equality proves nothing. Never a PASS.
            out.append(("P-11a", "NOT SHOWN", f"no file was capped on this image ({len(worker)} signed files, "
                                              f"worker and baseline agree on no cap)"))
        else:
            out.append(("P-11a", "PASS" if not differ else "FAIL",
                        f"{len(worker)} files; worker equals baseline on all but {differ}; capped {len(capped_names)}"))

        # ---- P-11b: unsigned ------------------------------------------------------------
        unsigned = tmp / "unsigned"
        unsigned.mkdir()
        shutil.copyfile(mie_exe, unsigned / "mie-unsigned.exe")
        lines = scan(mie_exe, unsigned / "mie-unsigned.exe", env)
        ok = len(lines) == 1 and not capped(lines[0])
        out.append(("P-11b", "PASS" if ok else "FAIL", f"unsigned program capped: {[capped(x) for x in lines]}"))

        first = files / capped_names[0] if capped_names else None
        # ---- P-11c: one byte changed in the signed range ----------------------------------
        if first is None:
            out.append(("P-11c", "NOT RUN", "no program got the cap here"))
        else:
            changed = tmp / "changed.exe"
            data = bytearray(first.read_bytes())
            data[0x400 if len(data) > 0x800 else len(data) // 2] ^= 0x01
            changed.write_bytes(bytes(data))
            lines = scan(mie_exe, changed, env)
            ok = len(lines) == 1 and not capped(lines[0])
            out.append(("P-11c", "PASS" if ok else "FAIL", f"{capped_names[0]} with one byte changed: "
                        f"capped {[capped(x) for x in lines]}"))

        # ---- P-11d: LocalMachine and CurrentUser Disallowed --------------------------------
        if first is None:
            out.append(("P-11d", "NOT RUN", "no program got the cap here"))
        else:
            cer = tmp / "leaf.cer"
            # The leaf certificate is taken from the file's own embedded signature (the one the cap was
            # decided on). Get-AuthenticodeSignature is only reported beside it. At 48ccbd2 it did not load in
            # Windows PowerShell 5.1 (see run_powershell); the InvokeMethodOnNull at 8d38d94 fits that cause.
            exported = run_powershell(
                f"$ErrorActionPreference = 'Stop'; $a = Get-AuthenticodeSignature -LiteralPath '{first}'; "
                f"Write-Output ('Get-AuthenticodeSignature: status ' + $a.Status + ', signer certificate present ' + "
                f"[bool]$a.SignerCertificate); "
                f"$c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2("
                f"[System.Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile('{first}')); "
                f"[IO.File]::WriteAllBytes('{cer}', "
                f"$c.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)); $c.Thumbprint")
            out_lines = exported.stdout.strip().splitlines() if exported.returncode == 0 else []
            thumbprint = out_lines[-1].strip() if out_lines else ""
            reported = out_lines[0].strip() if len(out_lines) > 1 else "not reported"
            print(f"P-11d {first.name}: {reported}; leaf from the embedded signature: thumbprint {thumbprint or 'none'}",
                  flush=True)
            if not thumbprint or not cer.is_file():
                out.append(("P-11d", "NOT RUN", f"the leaf certificate could not be exported: {exported.stderr[-300:]!r}"))
            else:
                results = {}
                for store, flags in (("LocalMachine", []), ("CurrentUser", ["-user"])):
                    added = subprocess.run(["certutil", *flags, "-addstore", "Disallowed", str(cer)],
                                           capture_output=True, text=True, timeout=120)
                    try:
                        lines = scan(mie_exe, first, env) if added.returncode == 0 else []
                        results[store] = (added.returncode, [capped(x) for x in lines])
                    finally:
                        subprocess.run(["certutil", *flags, "-delstore", "Disallowed", thumbprint],
                                       capture_output=True, text=True, timeout=120)
                lm, cu = results.get("LocalMachine"), results.get("CurrentUser")
                ok = lm is not None and lm[0] == 0 and lm[1] == [False]
                print(f"P-11d CurrentUser\\Disallowed only: capped {cu} (stated: not honoured by MIE's check)",
                      flush=True)
                out.append(("P-11d", "PASS" if ok else "FAIL",
                            f"LocalMachine\\Disallowed: certutil {lm and lm[0]}, capped {lm and lm[1]}; "
                            f"CurrentUser\\Disallowed only: capped {cu and cu[1]} (not honoured, as the release text says)"))

        # ---- P-11e: D-24, a member is never capped on Windows ------------------------------
        if first is None:
            out.append(("P-11e", "NOT RUN", "no program got the cap here"))
        else:
            archive = tmp / "member.zip"
            with zipfile.ZipFile(archive, "w", zipfile.ZIP_STORED) as z:
                z.write(first, first.name)
            lines = scan(mie_exe, archive, env)
            ok = len(lines) == 1 and not capped(lines[0])
            out.append(("P-11e", "PASS" if ok else "FAIL",
                        f"zip holding {first.name}: capped {[capped(x) for x in lines]} (D-24: no handle for a member)"))

        # ---- P-11f: the service says how the check works -----------------------------------
        st = subprocess.run([str(mie_exe), "status"], capture_output=True, text=True, env=env, timeout=30)
        text = json.loads(st.stdout).get("signature_check", "") if st.returncode == 0 else ""
        ok = "online revocation not checked" in text and "LocalMachine" in text and "empty path" in text
        out.append(("P-11f", "PASS" if ok else "FAIL", f"signature_check: {text!r}"))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return out
