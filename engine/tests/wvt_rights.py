#!/usr/bin/env python3
"""At which rights does WinVerifyTrust still accept a file? A MEASUREMENT, not a test: it never
fails (exit 0), except for a usage error (exit 2). Windows only.

Reviewer's term 1 for the Windows second-check helper (SIGNATURE_INTEGRATION.md sections 19 and
25.1): "a separate, short-lived helper process at the lowest rights at which WinVerifyTrust
works". This looks for a system program with an embedded signature (Windows Defender, PowerShell,
dotnet, Office, Microsoft, System32; at most 1,500 files looked at, files up to 4 MiB), COPIES it
into a folder of its own (the original is only read; nothing leaves the machine), and runs
mie-wvt-rights-probe on the copy. The probe asks WinVerifyTrust in its own process (the baseline)
and in a child started four ways: appcontainer, low-restricted, low, user. Printed:
  MEASURED <mode>: ...                 one line per way, with and without a path
  LOWEST RIGHTS AT WHICH WinVerifyTrust ACCEPTED (<path form>): <mode>
or NOT DETERMINED with the reason. One runner image, one Windows version: OBSERVED there only.

usage: wvt_rights.py <mie-wvt-rights-probe>
"""
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

MODES = ['appcontainer', 'low-restricted', 'low', 'user']  # from the most confined
ALL_APPLICATION_PACKAGES = 'S-1-15-2-1'


def embedded_signature(data):
    """True if the file is a PE image whose certificate table is present and ends at the end of
    the file (the reference's precheck rule; enough to choose a candidate, nothing more)."""
    try:
        if data[:2] != b'MZ':
            return False
        pe = struct.unpack_from('<I', data, 0x3C)[0]
        if data[pe:pe + 4] != b'PE\0\0':
            return False
        opt = pe + 24
        magic = struct.unpack_from('<H', data, opt)[0]
        entry = opt + (128 if magic == 0x10B else 144 if magic == 0x20B else -1)
        if entry < opt:
            return False
        address, size = struct.unpack_from('<II', data, entry)
        return size > 0 and address > 0 and address + size == len(data)
    except struct.error:
        return False


def candidates():
    roots = [os.path.join(os.environ.get('ProgramFiles', r'C:\Program Files'), d)
             for d in ('Windows Defender', 'PowerShell', 'dotnet', 'Microsoft Office', 'Common Files\\microsoft shared')]
    roots += [os.path.join(os.environ.get('ProgramFiles(x86)', r'C:\Program Files (x86)'), 'Microsoft'),
              os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32')]
    looked, found = 0, []
    for top in roots:
        for folder, _, names in os.walk(top):
            for name in sorted(names):
                if looked >= 1500 or len(found) >= 12:
                    print(f'looked at {looked} system programs; {len(found)} carry an embedded signature')
                    return found
                if not name.lower().endswith(('.exe', '.dll')):
                    continue
                full = os.path.join(folder, name)
                looked += 1
                try:
                    if os.path.getsize(full) > 4 * 1024 * 1024:
                        continue
                    with open(full, 'rb') as f:
                        if embedded_signature(f.read()):
                            found.append(full)
                except OSError:
                    continue
    print(f'looked at {looked} system programs; {len(found)} carry an embedded signature')
    return found


def grant_packages(folder):
    """An AppContainer child can load a program only from a folder the container may read (as
    sandbox_cases.py does for the test programs)."""
    done = subprocess.run(['icacls', folder, '/grant', f'*{ALL_APPLICATION_PACKAGES}:(OI)(CI)(RX)'],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
    print(f'setup: icacls {folder} grant ALL APPLICATION PACKAGES read+execute: exit {done.returncode}')


def run_probe(probe, subject):
    try:
        done = subprocess.run([probe, 'measure', subject], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=600)
    except (OSError, subprocess.TimeoutExpired) as e:
        print(f'probe did not run to its end: {e}')
        return []
    records = []
    for raw in done.stdout.splitlines():
        try:
            records.append(json.loads(raw.decode('ascii')))
        except ValueError:
            records.append({'record': 'unreadable', 'text': raw[:300].decode('ascii', 'replace')})
    if done.returncode != 0:
        print(f'probe exit code {done.returncode}; standard error: {done.stderr[:400]!r}')
    return records


def answer_text(answer):
    if not isinstance(answer, dict):
        return 'no answer'
    text = f"{answer.get('status')} {'ACCEPTED' if answer.get('accepted') else 'not accepted'}"
    if answer.get('accepted'):
        text += f", signer {answer.get('signer')!r}, chain {answer.get('chain_length')}"
    return text + f"; path: {answer.get('path_from_handle')}"


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    if os.name != 'nt':
        print('NOT RUN  WinVerifyTrust rights measurement: Windows only')
        return 0
    probe = os.path.abspath(sys.argv[1])
    grant_packages(os.path.dirname(probe))
    work = tempfile.mkdtemp(prefix='wvt-rights-')
    chosen = None
    for full in candidates():
        with open(full, 'rb') as f:
            data = f.read()
        copy = os.path.join(work, 'subject' + os.path.splitext(full)[1].lower())
        with open(copy, 'wb') as f:
            f.write(data)
        records = run_probe(probe, copy)
        base = next((r for r in records if r.get('record') == 'baseline'), None)
        if base is not None and base.get('with_path', {}).get('accepted'):
            chosen = (full, data, records)
            break
        print(f'candidate {full}: baseline not accepted ({answer_text((base or {}).get("with_path"))}); next')
    if chosen is None:
        print('NOT DETERMINED  no system program with an embedded signature that WinVerifyTrust accepts in this '
              'process was found here')
        shutil.rmtree(work, ignore_errors=True)
        return 0
    full, data, records = chosen
    print(f'measuring with a private copy of {full} (sha256 {hashlib.sha256(data).hexdigest()})')
    runs = {}
    for record in records:
        kind = record.get('record')
        if kind == 'baseline':
            print(f"BASELINE  {record.get('mode')}: with path {answer_text(record.get('with_path'))}; "
                  f"empty path {answer_text(record.get('empty_path'))}"
                  + (f"; error {record['error']}" if 'error' in record else ''))
        elif kind == 'run':
            runs[record.get('mode')] = record
            child = record.get('child')
            if isinstance(child, dict) and 'with_path' in child:
                print(f"MEASURED  {record['mode']}: runs as {child.get('self')}; with path "
                      f"{answer_text(child.get('with_path'))}; empty path {answer_text(child.get('empty_path'))}")
            else:
                print(f"MEASURED  {record['mode']}: the child gave no answer: end {record.get('end')}, exit "
                      f"{record.get('exit_code')}, detail {record.get('detail')!r}, child {child!r}, "
                      f"confinement {record.get('confinement')!r}")
        else:
            print(f'OTHER  {record}')
    for form in ('with_path', 'empty_path'):
        accepted = [m for m in MODES if isinstance(runs.get(m, {}).get('child'), dict)
                    and runs[m]['child'].get(form, {}).get('accepted')]
        label = 'path read back from the handle' if form == 'with_path' else 'empty path'
        if accepted:
            print(f'LOWEST RIGHTS AT WHICH WinVerifyTrust ACCEPTED ({label}): {accepted[0]} '
                  f'(accepted in: {", ".join(accepted)}; of {", ".join(MODES)})')
        else:
            print(f'LOWEST RIGHTS AT WHICH WinVerifyTrust ACCEPTED ({label}): NONE of {", ".join(MODES)}')
    shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
