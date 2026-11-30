#!/usr/bin/env python3
"""CI test: the service and the command line talk over the local channel, and scan.

Usage: service_smoke.py <path to mie-service> <path to mie> <repository>

Checks: the service refuses to start on data that is not this build's (exit 7); it starts on
the repository's data (staged here as stage.py stages it) and answers ping and status, with the
engine ready and the pinned reputation list named; `mie scan` gives CLEAN (exit 0) for a plain
text file, MALICIOUS (exit 2) for the EICAR test file made here, NOT SCANNED (exit 3) for a
missing path and, on Linux, a symbolic link; a folder scan reports every file and exits 2; an
unknown operation is refused by the command line; a second service on the same endpoint exits
with code 3; shutdown stops the service with exit code 0; afterwards the command line reports
"not reachable" (exit code 4); the service opened no TCP or UDP listening port (checked on
Linux from /proc, where the process's sockets can be listed without extra tools).

The only test file with a detection is EICAR, the industry's harmless test string, made here
from two halves (no file of the repository holds it whole) and never downloaded.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

SERVICE, CLI, REPO = sys.argv[1], sys.argv[2], sys.argv[3]
failures = []
# The owner's reputation option A (B-4588); also engine/packaging/common_checks.py.
APPROVED_REPUTATION_SHA256 = '9bc5eb4e0f46bde371483ef3499fd082e3ab17b928f77eb41d68ca047f782a49'
EICAR = ('X5O!P%@AP[4\\PZX54(P^)7CC)7}$' + 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*').encode('ascii')


def check(name, condition, detail=''):
    print(f"{'PASS' if condition else 'FAIL'}  {name} {detail}")
    if not condition:
        failures.append(name)


def cli(endpoint, *args, timeout=30):
    out = subprocess.run([CLI, '--endpoint', endpoint, *args], capture_output=True, timeout=timeout)
    return out.returncode, out.stdout.decode('utf-8', 'replace').strip(), out.stderr.decode('utf-8', 'replace').strip()


def stage_data(target):
    """data/ as engine/packaging/stage.py lays it out, from the repository's files."""
    os.makedirs(os.path.join(target, 'rules'))
    shutil.copyfile(os.path.join(REPO, 'engine', 'data', 'scoring.stage1.json'), os.path.join(target, 'scoring.json'))
    shutil.copyfile(os.path.join(REPO, 'data', 'reputation.json'), os.path.join(target, 'reputation.json'))
    shutil.copyfile(os.path.join(REPO, 'config', 'trusted_publishers.json'),
                    os.path.join(target, 'trusted_publishers.json'))
    os.makedirs(os.path.join(target, 'trust'))
    shutil.copyfile(os.path.join(REPO, 'trust', 'authenticode_roots.pem'),
                    os.path.join(target, 'trust', 'authenticode_roots.pem'))
    rules = os.path.join(REPO, 'engine', 'data', 'rules-stage1')
    for name in sorted(os.listdir(rules)):
        if name.endswith(('.yar', '.yara')) and os.path.isfile(os.path.join(rules, name)):
            shutil.copyfile(os.path.join(rules, name), os.path.join(target, 'rules', name))
    return target


def grant_container_access():
    """Windows: the worker's AppContainer (ALL APPLICATION PACKAGES, S-1-15-2-1) must be able to
    read the program folder. The installer does this for the product; worker_cases.py does it
    for the build folder too, but may run after this test."""
    folder = os.path.dirname(os.path.abspath(SERVICE))
    granted = subprocess.run(['icacls', folder, '/grant', '*S-1-15-2-1:(OI)(CI)(RX)'],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    print('setup: icacls %s grant S-1-15-2-1 read+execute: exit %d, %s' % (
        folder, granted.returncode, granted.stdout.decode('ascii', 'replace').strip()[-200:]), flush=True)


def intact(path, digest):
    """The file is still there with these bytes (on Windows another scanner may take it away)."""
    try:
        with open(path, 'rb') as f:
            return hashlib.sha256(f.read()).hexdigest() == digest
    except OSError:
        return False


def scan_lines(out):
    """The JSON lines of `mie --json scan`."""
    return [json.loads(line) for line in out.splitlines() if line.strip()]


def inet_sockets_of(pid):
    """Linux only: number of sockets of the process that are not Unix-domain sockets."""
    count = 0
    fd_dir = f'/proc/{pid}/fd'
    inodes = set()
    for fd in os.listdir(fd_dir):
        try:
            target = os.readlink(os.path.join(fd_dir, fd))
        except OSError:
            continue
        if target.startswith('socket:['):
            inodes.add(target[len('socket:['):-1])
    if not inodes:
        return 0
    # Unix-domain sockets are listed in /proc/net/unix with their inode in the last-but-one field.
    unix_inodes = set()
    with open('/proc/net/unix', encoding='utf-8') as f:
        next(f)
        for line in f:
            parts = line.split()
            if len(parts) >= 7:
                unix_inodes.add(parts[6])
    for inode in inodes:
        if inode not in unix_inodes:
            count += 1
    return count


if os.name == 'nt':
    grant_container_access()

with tempfile.TemporaryDirectory(prefix='mie-svc-') as tmp:
    if os.name == 'nt':
        endpoint = r'\\.\pipe\DexmondMIE.smoke.%d' % os.getpid()
    else:
        os.chmod(tmp, 0o700)
        endpoint = os.path.join(tmp, 'service.sock')

    code, _, err = cli(endpoint, 'ping')
    check('command line reports "not reachable" when no service runs', code == 4, f'(exit {code}: {err})')

    data = stage_data(os.path.join(tmp, 'data'))
    # Data that is not this build's: the service must not start (exit 7), before it listens.
    changed = stage_data(os.path.join(tmp, 'data-changed'))
    with open(os.path.join(changed, 'reputation.json'), 'rb') as f:
        text = f.read()
    assert b'"trusted": {}' in text
    with open(os.path.join(changed, 'reputation.json'), 'wb') as f:
        f.write(text.replace(b'"trusted": {}', b'"trusted": {"' + b'0' * 64 + b'": "x"}'))
    for label, folder, expected in (('a trusted hash added to the reputation list', changed,
                                     'data file changed: reputation.json'),
                                    ('no data folder', os.path.join(tmp, 'no-such-folder'),
                                     'the scoring table cannot be read')):
        refused = subprocess.run([SERVICE, '--endpoint', endpoint, '--data', folder], capture_output=True, timeout=60)
        refused_err = refused.stderr.decode('utf-8', 'replace').strip()
        check(f'the service will not start on data that is not this build\'s ({label}): exit 7',
              refused.returncode == 7 and expected in refused_err, f'(exit {refused.returncode}: {refused_err})')
    code, _, err = cli(endpoint, 'ping')
    check('nothing listens after the refusals', code == 4, f'(exit {code}: {err})')

    service = subprocess.Popen([SERVICE, '--endpoint', endpoint, '--data', data], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE)
    started = time.perf_counter()
    try:
        ready = False
        for _ in range(600):
            code, out, err = cli(endpoint, 'ping')
            if code == 0:
                ready = True
                break
            if service.poll() is not None:
                break
            time.sleep(0.05)
        # A measurement for A-8 (service ready within 2 s of start), not this test's pass line:
        # it includes starting the command line each round and the runner's load.
        print('MEASURED  first ping answered %.3f s after the service was started (this runner)' %
              (time.perf_counter() - started), flush=True)
        check('service starts and answers ping', ready, f'(last exit {code}: {out} {err})')

        if ready:
            body = json.loads(out)
            check('ping answer is ok with pong', body.get('ok') is True and body.get('pong') is True, f'({body})')

            # ping and status are answered at once; the engine says "starting" until its first
            # worker is ready
            status, waited = {}, time.perf_counter()
            while time.perf_counter() - waited < 120:
                code, out, err = cli(endpoint, 'status')
                status = json.loads(out) if code == 0 else {}
                if code != 0 or status.get('engine') != 'starting':
                    break
                time.sleep(0.05)
            print('MEASURED  engine left "starting" %.3f s after the service was started (this runner)' %
                  (time.perf_counter() - started), flush=True)
            check('status answers', code == 0, f'(exit {code}: {err})')
            check('status says the engine is ready, with the rules ON and the approved reputation list',
                  status.get('engine') == 'ready' and status.get('monitoring') is False and status.get('rules') == 'ON'
                  and len(status.get('rules_sha256', '')) == 64 and status.get('profile') == 'stage1'
                  and status.get('reputation_sha256') == APPROVED_REPUTATION_SHA256
                  and 'revocation not checked' in status.get('signature_check', ''), f'({status})')

            files = os.path.join(tmp, 'files')
            os.mkdir(files)
            plain = os.path.join(files, 'plain.txt')
            with open(plain, 'wb') as f:
                f.write(b'A plain text file with nothing in it worth a finding.\n' * 20)
            eicar = os.path.join(files, 'eicar.com')
            with open(eicar, 'wb') as f:
                f.write(EICAR)
            eicar_sha256 = hashlib.sha256(EICAR).hexdigest()
            check('the test file made here is the EICAR test file of the reputation list',
                  eicar_sha256 == '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f')

            code, out, err = cli(endpoint, '--json', 'scan', plain, timeout=180)
            lines = scan_lines(out) if code in (0, 1, 2, 3) else []
            verdict = lines[0]['result'].get('verdict') if len(lines) == 1 and lines[0].get('result') else None
            check('scan of a plain text file: CLEAN, exit 0', code == 0 and verdict == 'CLEAN',
                  f'(exit {code}: {out[:400]} {err})')
            measured = lines[0].get('measured') if len(lines) == 1 else None
            numeric = isinstance(measured, dict) and all(
                isinstance(measured.get(k), (int, float)) and not isinstance(measured.get(k), bool)
                for k in ('total_ms', 'worker_run_ms', 'wait_ready_ms', 'peak_memory_bytes', 'attempts'))
            check('the scan answer carries "measured", every field a number (T-3)', numeric, f'({measured})')
            if numeric:
                print('MEASURED  plain file through the service: %s' % json.dumps(measured, sort_keys=True))
            # On Windows the system's own scanner may block or remove the test file. Then the
            # EICAR cases are NOT RUN (never a pass); on Linux they must run.
            eicar_usable = intact(eicar, eicar_sha256)
            if eicar_usable:
                code, out, err = cli(endpoint, '--json', 'scan', eicar, timeout=180)
                eicar_usable = intact(eicar, eicar_sha256)
            if eicar_usable:
                lines = scan_lines(out) if code in (0, 1, 2, 3) else []
                result = lines[0].get('result') or {} if len(lines) == 1 else {}
                check('scan of the EICAR test file: MALICIOUS, exit 2, with its SHA-256',
                      code == 2 and str(result.get('verdict', '')).startswith('MALICIOUS')
                      and result.get('hashes', {}).get('sha256') == eicar_sha256,
                      f'(exit {code}: {out[:600]} {err})')
            elif os.name == 'nt':
                print('NOT RUN  scan of the EICAR test file: the file was blocked or removed on this system '
                      '(not by MIE); the folder scan below is NOT RUN too')
            else:
                check('the EICAR test file stays in place for the scan', False)
            code, out, err = cli(endpoint, 'scan', os.path.join(files, 'no-such-file'), timeout=180)
            check('scan of a missing path: NOT SCANNED, exit 3', code == 3 and out.startswith('NOT SCANNED'),
                  f'(exit {code}: {out} {err})')
            if os.name != 'nt':
                link = os.path.join(tmp, 'link-to-plain')
                os.symlink(plain, link)
                code, out, err = cli(endpoint, 'scan', link, timeout=180)
                check('scan of a symbolic link: NOT SCANNED (not followed), exit 3',
                      code == 3 and out.startswith('NOT SCANNED'), f'(exit {code}: {out} {err})')
            else:
                print('NOT RUN  scan of a symbolic link: making one needs a right the Windows runner may not give')
            if eicar_usable:
                code, out, err = cli(endpoint, '--json', 'scan', files, timeout=300)
                lines = scan_lines(out) if code in (0, 1, 2, 3) else []
                names = sorted(os.path.basename(line.get('path', '')) for line in lines)
                check('scan of a folder: one line per file, exit 2 (one MALICIOUS)',
                      code == 2 and names == ['eicar.com', 'plain.txt'], f'(exit {code}: {names} {err})')
            # A-4: a junction (Windows) and a link to a folder are NOT SCANNED and never walked into.
            walk = os.path.join(tmp, 'walk')
            target = os.path.join(tmp, 'walk-target')
            os.mkdir(walk)
            os.mkdir(target)
            with open(os.path.join(walk, 'a.txt'), 'wb') as f:
                f.write(b'A plain text file with nothing in it worth a finding.\n' * 20)
            with open(os.path.join(target, 'inside.txt'), 'wb') as f:
                f.write(b'Reached only through a link or junction.\n' * 20)
            expected = {'a.txt': 'CLEAN'}
            if os.name == 'nt':
                made = subprocess.run(['cmd', '/c', 'mklink', '/J', os.path.join(walk, 'junction'), target],
                                      capture_output=True, timeout=60)
                if made.returncode == 0:
                    expected['junction'] = 'NOT SCANNED'
                    code, out, err = cli(endpoint, 'scan', os.path.join(walk, 'junction'), timeout=180)
                    check('scan of a junction: NOT SCANNED, exit 3', code == 3 and out.startswith('NOT SCANNED'),
                          f'(exit {code}: {out} {err})')
                else:
                    print('NOT RUN  junction case: mklink /J failed: %r' % made.stdout[-200:])
            try:
                os.symlink(target, os.path.join(walk, 'folder-link'), target_is_directory=True)
                expected['folder-link'] = 'NOT SCANNED'
            except OSError as e:
                print('NOT RUN  link-to-folder case: this system refused to make one (%s)' % e)
            code, out, err = cli(endpoint, '--json', 'scan', walk, timeout=300)
            lines = scan_lines(out) if code in (0, 1, 2, 3) else []
            got = {os.path.basename(line.get('path', '')): line.get('label', '') for line in lines}
            labels_ok = set(got) == set(expected) and all(got[k].startswith(v) for k, v in expected.items())
            check('folder walk: links and junctions are reported NOT SCANNED and never walked into '
                  '(inside.txt not reached)', labels_ok and 'inside.txt' not in got
                  and code == (3 if len(expected) > 1 else 0), f'(exit {code}: {got} {err[:300]})')

            # MIE's own data (the staged folder): never MALICIOUS, never MEDIUM or above; every LOW is
            # listed with its findings (reviewer's line, gates file §21.1). The installed program folder
            # is checked by the package tests.
            code, out, err = cli(endpoint, '--json', 'scan', data, timeout=600)
            lines = scan_lines(out) if code in (0, 1, 2, 3) else []
            high = [ln for ln in lines if str((ln.get('result') or {}).get('verdict', '')).startswith('MALICIOUS')
                    or ((ln.get('result') or {}).get('score') or 0) >= 30]
            unanswered = [ln.get('path') for ln in lines if not isinstance(ln.get('result'), dict)]
            judged = [ln for ln in lines if isinstance(ln.get('result'), dict) and ln['result'].get('state') == 'scanned']
            for ln in lines:
                r = ln.get('result') or {}
                if (r.get('score') or 0) > 0 or r.get('state') != 'scanned':
                    print('LISTED  own file %s: %s %s' % (ln.get('path'), ln.get('label'),
                                                          sorted({f.get('category') for f in r.get('findings', [])})))
            check("MIE's own data folder: every file answered, none MALICIOUS or MEDIUM and above",
                  bool(lines) and not high and not unanswered and bool(judged),
                  f'({len(lines)} files, {len(judged)} scanned; without an answer: {unanswered}; too high: '
                  f'{[(h.get("path"), h.get("label")) for h in high]})')

            code, out, err = cli(endpoint, 'scan', timeout=30)
            check('mie scan without a path is a usage error with exit 3, never 2 (MALICIOUS)', code == 3,
                  f'(exit {code}: {err[:200]})')
            code, out, err = cli(endpoint, 'status')
            check('the service still answers after the scans', code == 0, f'(exit {code}: {err})')
            check('status carries protocol 1 and result schema 1',
                  status.get('protocol') == 1 and status.get('result_schema') == 1, f'({status})')
            check('status carries the pid of the service', status.get('pid') == service.pid,
                  f'(status {status.get("pid")}, started {service.pid})')

            second = subprocess.run([SERVICE, '--endpoint', endpoint, '--data', data], capture_output=True, timeout=60)
            check('a second service on the same endpoint exits with code 3', second.returncode == 3,
                  f'(exit {second.returncode}: {second.stderr.decode("utf-8", "replace").strip()})')

            code, out, err = cli(endpoint, 'ping')
            check('the first service still answers after the second one was refused', code == 0, f'(exit {code}: {err})')

            if sys.platform.startswith('linux'):
                n = inet_sockets_of(service.pid)
                check('the service holds no socket other than Unix-domain sockets', n == 0, f'({n} found)')
            else:
                print('NOT RUN  no-TCP/UDP-socket check: only implemented for Linux')

            code, out, err = cli(endpoint, 'shutdown')
            check('shutdown is accepted', code == 0, f'(exit {code}: {out} {err})')
            try:
                exit_code = service.wait(timeout=15)
            except subprocess.TimeoutExpired:
                exit_code = None
            check('the service stops with exit code 0 after shutdown', exit_code == 0, f'(exit {exit_code})')

            code, _, err = cli(endpoint, 'ping')
            check('command line reports "not reachable" after shutdown', code == 4, f'(exit {code}: {err})')

            # the endpoint can be used again
            again = subprocess.Popen([SERVICE, '--endpoint', endpoint, '--data', data], stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE)
            try:
                ok = False
                for _ in range(600):
                    code, out, err = cli(endpoint, 'ping')
                    if code == 0:
                        ok = True
                        break
                    if again.poll() is not None:
                        break
                    time.sleep(0.1)
                check('a new service can take the endpoint after the old one stopped', ok, f'(exit {code}: {err})')
                cli(endpoint, 'shutdown')
                again.wait(timeout=15)
            finally:
                if again.poll() is None:
                    again.kill()
    finally:
        if service.poll() is None:
            service.kill()
            service.wait(timeout=15)

    code = subprocess.run([CLI, '--endpoint', endpoint, 'bogus'], capture_output=True, timeout=30).returncode
    check('an unknown command-line operation is a usage error (exit 2)', code == 2, f'(exit {code})')

    # The channel name held by ANOTHER account: neither program may treat that as "running" or
    # as "not running"; both must say in plain words that MIE is not protecting this computer.
    # Built here by handing the socket directory to root, which needs sudo without a password
    # (present on the GitHub Ubuntu runner).
    HELD = 'not protected by MIE'
    if os.name == 'nt':
        print('NOT RUN  channel name held by another account: on Windows this needs a pipe created by '
              'another account, which this test cannot make; not written in week 0')
    else:
        held_dir = os.path.join(tmp, 'held')
        os.mkdir(held_dir, 0o700)
        took = subprocess.run(['sudo', '-n', 'chown', 'root:root', held_dir], capture_output=True)
        if took.returncode != 0:
            print('NOT RUN  channel name held by another account: no password-less sudo to hand the '
                  'directory to another account')
        else:
            try:
                held_endpoint = os.path.join(held_dir, 'service.sock')
                code, out, err = cli(held_endpoint, 'ping')
                check('command line: channel name held by another account gives exit 6 and the plain sentence',
                      code == 6 and HELD in err, f'(exit {code}: {err})')
                refused = subprocess.run([SERVICE, '--endpoint', held_endpoint, '--data', data], capture_output=True,
                                         timeout=60)
                refused_err = refused.stderr.decode('utf-8', 'replace').strip()
                check('service: channel name held by another account gives exit 5 and the plain sentence',
                      refused.returncode == 5 and HELD in refused_err,
                      f'(exit {refused.returncode}: {refused_err})')
            finally:
                subprocess.run(['sudo', '-n', 'chown', f'{os.getuid()}:{os.getgid()}', held_dir],
                               capture_output=True)

print(f'service_smoke: {len(failures)} failed')
sys.exit(1 if failures else 0)
