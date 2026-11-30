#!/usr/bin/env python3
"""At which rights does WinVerifyTrust still accept a file? A MEASUREMENT, not a test: the
measurement itself never fails (exit 0); exit 1 only when a NEGATIVE CONTROL is accepted (below);
exit 2 on a usage error. Windows only.

Negative controls (reviewer B-4471 condition 1), in the ruled mode only (AppContainer, inherited
read handle, empty path) and in this process for comparison: an unsigned copy (certificate table
removed) and a tampered copy (one byte changed in the first section) of the measured file. Each
prints its status code; either one ACCEPTED fails the test.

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


def certificate_entry(data):
    """(offset of the certificate-table directory entry, table address, table size), or None."""
    try:
        pe = struct.unpack_from('<I', data, 0x3C)[0]
        opt = pe + 24
        magic = struct.unpack_from('<H', data, opt)[0]
        entry = opt + (128 if magic == 0x10B else 144 if magic == 0x20B else -1)
        if entry < opt:
            return None
        address, size = struct.unpack_from('<II', data, entry)
        return entry, address, size
    except struct.error:
        return None


def unsigned_copy(data):
    """The signed file with its certificate table removed: directory entry zeroed, table cut off."""
    entry, address, _ = certificate_entry(data)
    out = bytearray(data[:address])
    out[entry:entry + 8] = b'\0' * 8
    return bytes(out)


def tampered_copy(data):
    """The signed file with one byte changed in its signed range: the middle byte of the first
    section's raw data (hashed by Authenticode; not the checksum, the certificate entry or table).
    Returns (bytes, offset)."""
    pe = struct.unpack_from('<I', data, 0x3C)[0]
    sections = pe + 24 + struct.unpack_from('<H', data, pe + 20)[0]
    raw_size, raw_pointer = struct.unpack_from('<II', data, sections + 16)
    _, address, _ = certificate_entry(data)
    at = raw_pointer + raw_size // 2
    if raw_size == 0 or at >= address:
        return None, None
    out = bytearray(data)
    out[at] ^= 0xFF
    return bytes(out), at


# A refusal counts only as a TRUST VERDICT of the expected kind (reviewer B-4475): for the unsigned
# copy a 0x800Bxxxx code (0x800B0100 TRUST_E_NOSIGNATURE expected), for the tampered copy a
# 0x8009xxxx signature code (0x80096010 TRUST_E_BAD_DIGEST expected). Anything else (an access or
# availability error) shows only that the call failed: "REFUSED for another reason", NOT SHOWN.
VERDICT_PREFIX = {'unsigned': '0x800B', 'tampered': '0x8009'}


def run_control(probe, name, data, work, original_accepted):
    """Runs one negative control in the ruled mode (B-4471 condition 1). True when a trust verdict of
    the expected kind is shown in the AppContainer AND the same run showed the original accepted
    there with an empty path; False when accepted (a failure); None when not shown."""
    path = os.path.join(work, f'control-{name}.dll')
    with open(path, 'wb') as f:
        f.write(data)
    try:
        done = subprocess.run([probe, 'control', path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300)
    except (OSError, subprocess.TimeoutExpired) as e:
        print(f'CONTROL {name}: NOT SHOWN: the probe did not run to its end: {e}')
        return None
    answers = {}
    for raw in done.stdout.splitlines():
        try:
            record = json.loads(raw.decode('ascii'))
        except ValueError:
            continue
        if record.get('record') == 'baseline':
            answers['in this process (empty path)'] = record.get('empty_path')
        elif record.get('record') == 'run':
            child = record.get('child')
            answers['appcontainer (empty path)'] = child.get('empty_path') if isinstance(child, dict) else None
            if not isinstance(child, dict):
                print(f"CONTROL {name}: the AppContainer child gave no answer: end {record.get('end')}, exit "
                      f"{record.get('exit_code')}, detail {record.get('detail')!r}")
    accepted_anywhere, ruled_mode_verdict = False, None
    for where in ('in this process (empty path)', 'appcontainer (empty path)'):
        answer = answers.get(where)
        if not isinstance(answer, dict):
            print(f'CONTROL {name}: {where}: NOT SHOWN (no answer)')
            continue
        status = str(answer.get('status'))
        if answer.get('accepted'):
            print(f'CONTROL {name}: {where}: status {status} ACCEPTED: FAIL')
            accepted_anywhere = True
            continue
        is_verdict = status.upper().startswith(VERDICT_PREFIX[name].upper())
        print(f"CONTROL {name}: {where}: status {status} "
              f"{'REFUSED (trust verdict)' if is_verdict else 'REFUSED for another reason ' + status + ': NOT SHOWN'}")
        if where.startswith('appcontainer'):
            ruled_mode_verdict = is_verdict
    if accepted_anywhere:
        return False
    if not original_accepted:
        print(f'CONTROL {name}: NOT SHOWN: the same run did not show the original accepted in the AppContainer '
              f'with an empty path')
        return None
    return True if ruled_mode_verdict else None


def probe_records(probe, arguments, timeout=300):
    try:
        done = subprocess.run([probe] + arguments, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        print(f'probe {arguments[0]} did not run to its end: {e}')
        return []
    records = []
    for raw in done.stdout.splitlines():
        try:
            records.append(json.loads(raw.decode('ascii')))
        except ValueError:
            records.append({'record': 'unreadable', 'text': raw[:300].decode('ascii', 'replace')})
    return records


def status_of(answer):
    return answer.get('status') if isinstance(answer, dict) else None


def control_statuses(records, field='empty_path'):
    """(in-process status, AppContainer status) of a control/revocation run, None where not answered."""
    here = container = None
    for r in records:
        if r.get('record') == 'baseline':
            here = status_of(r.get(field))
        elif r.get('record') == 'run':
            child = r.get('child')
            container = status_of(child.get(field)) if isinstance(child, dict) else None
            if not isinstance(child, dict):
                print(f"      AppContainer child gave no answer: end {r.get('end')}, exit {r.get('exit_code')}, "
                      f"detail {r.get('detail')!r}")
    return here, container


def revocation_measurements(probe, subject):
    """R-REV, reviewer B-4477 and B-4539. No network anywhere. (a) whole-chain revocation from cached
    data only. (d) the subject's OWN leaf certificate in a Disallowed store, first CurrentUser, then
    LocalMachine (where Windows' automatic disallowed list lives): explicit distrust expected
    (0x800B0111 TRUST_E_EXPLICIT_DISTRUST), then the leaf is removed and the store's count printed.
    Returns False only when a leaf this run added could not be removed again."""
    here, container = control_statuses(probe_records(probe, ['revocation', subject]), 'wholechain_empty_path')
    print(f'R-REV (a) whole-chain revocation, cached data only, empty path: in this process {here}; '
          f'in the AppContainer {container}')
    # (d) changes a certificate store of the machine it runs on: GitHub-hosted CI runners only
    # (reviewer B-4478); the probe refuses it elsewhere too.
    if os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted':
        print('R-REV (d) NOT RUN: not a CI runner (GITHUB_ACTIONS=true and RUNNER_ENVIRONMENT=github-hosted '
              'are both required)')
        return True
    cleaned = True
    for store, label in (('user', 'CurrentUser'), ('machine', 'LocalMachine')):
        cleaned = disallow_measurement(probe, subject, store, label) and cleaned
    return cleaned


def disallow_measurement(probe, subject, store, label):
    """R-REV (d) with one Disallowed store. False only when the leaf this run added stayed there."""
    tag = f'R-REV (d) {label}'
    added = probe_records(probe, ['disallow', 'add', subject, store])
    add = next((r for r in added if r.get('record') == 'disallow'), {})
    print(f"{tag} setup: leaf sha1 {add.get('leaf_sha1_thumbprint')} into {label}\\Disallowed: added "
          f"{add.get('added')}; count before {add.get('count_before')}, after {add.get('count_after')}"
          + (f"; error {add['error']}" if 'error' in add else ''))
    if not add.get('added'):
        print(f'{tag}: NOT SHOWN (the leaf was not added by this run; nothing is removed)')
        return True
    removed_ok = False
    try:
        here, container = control_statuses(probe_records(probe, ['control', subject]))
        for where, status in (('in this process', here), ('in the AppContainer', container)):
            distrust = status is not None and status.upper() == '0X800B0111'
            print(f"{tag} leaf disallowed, empty path, {where}: status {status} "
                  f"{'EXPLICIT DISTRUST SHOWN' if distrust else 'explicit distrust NOT SHOWN'}")
    finally:
        gone = probe_records(probe, ['disallow', 'remove', subject, store])
        remove = next((r for r in gone if r.get('record') == 'disallow'), {})
        removed_ok = bool(remove.get('removed'))
        print(f"{tag} clean-up: leaf removed {remove.get('removed')}; count before {remove.get('count_before')}, "
              f"after {remove.get('count_after')}" + (f"; error {remove['error']}" if 'error' in remove else ''))
    here, container = control_statuses(probe_records(probe, ['control', subject]))
    print(f'{tag} after the clean-up, the original again: in this process {here}; in the AppContainer {container}')
    return removed_ok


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
    for mode, record in runs.items():
        if not (isinstance(record.get('child'), dict) and 'with_path' in record['child']):
            print(f"NOT MEASURED  {mode}: the child exited {record.get('exit_code')} without an answer; nothing is "
                  f"claimed about this mode (reviewer B-4471 condition 4)")

    # Negative controls in the ruled mode: AppContainer, inherited read handle, empty path (B-4471).
    # An unsigned PE must not be accepted; a signed copy with one byte changed in the signed range must
    # be refused (TRUST_E_BAD_DIGEST 0x80096010 expected, any refusal counts).
    container = runs.get('appcontainer', {}).get('child')
    original_accepted = bool(isinstance(container, dict) and container.get('empty_path', {}).get('accepted'))
    print(f"CONTROL baseline: the original in the AppContainer with an empty path: "
          f"{'ACCEPTED' if original_accepted else 'NOT accepted in this run'}")
    tampered, at = tampered_copy(data)
    results = {'unsigned': run_control(probe, 'unsigned', unsigned_copy(data), work, original_accepted)}
    if tampered is None:
        print('CONTROL tampered: NOT SHOWN: no byte of the first section lies before the certificate table')
        results['tampered'] = None
    else:
        print(f'CONTROL tampered: byte at offset {at} (middle of the first section) changed')
        results['tampered'] = run_control(probe, 'tampered', tampered, work, original_accepted)
    for name, verdict in results.items():
        print(f"CONTROL {name}: {'PASS (trust verdict in the AppContainer)' if verdict else 'FAIL (accepted)' if verdict is False else 'NOT SHOWN'}")
    # R-REV measurements (B-4477) on the measured copy itself.
    cleaned = revocation_measurements(probe, copy)
    shutil.rmtree(work, ignore_errors=True)
    # The measurement never fails; an ACCEPTED control does (the mode would accept what it must refuse),
    # and so does a leaf this run put into the Disallowed store and could not take out again.
    if not cleaned:
        print('FAIL  a leaf added to a Disallowed store could not be removed')
    return 1 if any(v is False for v in results.values()) or not cleaned else 0


if __name__ == '__main__':
    sys.exit(main())
