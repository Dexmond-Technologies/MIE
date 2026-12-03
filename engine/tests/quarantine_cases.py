#!/usr/bin/env python3
"""CI test: quarantine and restore through the real service (S6; design A-5; reviewer's S6-1..S6-4).

Usage: quarantine_cases.py <mie-service> <mie> <repository>

Each case prints PASS, FAIL, NOT RUN or NOT TESTED with its reason (only FAIL fails the test).
  Q-1  round trip: quarantine then restore gives identical bytes (SHA-256 compared); the item is gone
  Q-2  the service refuses add/restore/delete without "confirm": true, and an id of the wrong shape
  Q-3  a link at the source is refused; the link and its target are untouched
  Q-4  an existing file at the destination is never overwritten: the restore is name.restored
  Q-5  a dangling link at the destination is never followed: name.restored, the link still dangling
  Q-6  S6-1: the parent folder swapped for a link (junction on Windows) after quarantine: the restore
       is refused and nothing is written behind the link
  Q-7  the file changed between the scan and the quarantine: refused, the original untouched
  Q-8  a read-only file is quarantined and restored with identical bytes
  Q-9  the store is owner-only: mode 0700/0600 (Linux) or an access list naming only the user (Windows)
  Q-10 S6-3: half items (a record without bytes, bytes without a record) are listed as damaged and
       can be deleted
  Q-11 the parent folder gone: the restore is refused, the item kept
  Q-12 Windows: a file another program holds open is refused, the original untouched
  Q-13 S6-4 Windows: a FAT volume (a VHD made with diskpart): add either quarantines with the original
       gone (the removal method printed), or refuses AT THE DELETE STEP with it untouched; a refusal
       before that step is NOT SHOWN; NOT TESTED where the runner cannot make the volume
  Q-14 the interactive add: the "yes" typed 7 s after the question still quarantines (the command
       line reconnects after the question; the service closes an idle connection after 5 s)
  Q-15 a file reached through a linked folder (junction on Windows): the record holds the real
       folder, so the restore succeeds there
  Q-16 MIE's own data (a pinned file) is never quarantined (reviewer's L-4); the file is untouched
Files are made here; nothing is downloaded. The quarantine folder is a temporary one (--quarantine).
"""
import hashlib
import json
import os
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

SERVICE, CLI, REPO = sys.argv[1], sys.argv[2], sys.argv[3]
WINDOWS = os.name == 'nt'
failures = []


def check(name, condition, detail=''):
    print(f"{'PASS' if condition else 'FAIL'}  {name} {detail}", flush=True)
    if not condition:
        failures.append(name)


def sha(path):
    with open(path, 'rb') as f:
        return hashlib.sha256(f.read()).hexdigest()


def stage_data(target):
    os.makedirs(os.path.join(target, 'rules'))
    os.makedirs(os.path.join(target, 'trust'))
    copies = [(('engine', 'data', 'scoring.stage1.json'), ('scoring.json',)),
              (('data', 'reputation.json'), ('reputation.json',)),
              (('config', 'trusted_publishers.json'), ('trusted_publishers.json',)),
              (('trust', 'authenticode_roots.pem'), ('trust', 'authenticode_roots.pem'))]
    for source, dest in copies:
        shutil.copyfile(os.path.join(REPO, *source), os.path.join(target, *dest))
    rules = os.path.join(REPO, 'engine', 'data', 'rules-stage1')
    for name in sorted(os.listdir(rules)):
        if name.endswith(('.yar', '.yara')):
            shutil.copyfile(os.path.join(rules, name), os.path.join(target, 'rules', name))
    return target


class Channel:
    """The local channel, raw: for requests the command line never sends (no confirmation)."""

    def __init__(self, endpoint):
        self.endpoint = endpoint
        self.next_id = 1

    def ask(self, op, body):
        frame = json.dumps({'v': 1, 'id': self.next_id, 'type': 'request', 'op': op, 'body': body}).encode()
        self.next_id += 1
        data = struct.pack('>I', len(frame)) + frame
        if WINDOWS:
            with open(self.endpoint, 'r+b', buffering=0) as pipe:
                pipe.write(data)
                length = struct.unpack('>I', pipe.read(4))[0]
                answer = pipe.read(length)
        else:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(120)
                s.connect(self.endpoint)
                s.sendall(data)
                head = b''
                while len(head) < 4:
                    head += s.recv(4 - len(head))
                length = struct.unpack('>I', head)[0]
                answer = b''
                while len(answer) < length:
                    answer += s.recv(length - len(answer))
        return json.loads(answer.decode())['body']


def cli(endpoint, *args, timeout=300):
    done = subprocess.run([CLI, '--endpoint', endpoint, *args], capture_output=True, timeout=timeout)
    return done.returncode, done.stdout.decode('utf-8', 'replace').strip(), done.stderr.decode('utf-8', 'replace').strip()


def same_place(a, b):
    """The same folder (resolved: the record holds the real folder, and Windows may give long names
    where the test has short ones) and the same file name."""
    if a is None or b is None:
        return False
    return (os.path.normcase(os.path.realpath(os.path.dirname(a))) == os.path.normcase(os.path.realpath(os.path.dirname(b)))
            and os.path.basename(a) == os.path.basename(b))


def write(path, data):
    with open(path, 'wb') as f:
        f.write(data)


def quarantine(endpoint, path):
    code, out, err = cli(endpoint, '--yes', 'quarantine', 'add', path)
    item = out.split('quarantined as ', 1)[1].strip() if code == 0 and 'quarantined as ' in out else None
    return code, item, err


def restore(endpoint, item):
    code, out, err = cli(endpoint, '--yes', 'quarantine', 'restore', item)
    where = out.split('restored to ', 1)[1].strip() if code == 0 and 'restored to ' in out else None
    return code, where, err


def link_or_junction(target, link):
    """A link to a folder: a junction on Windows (no special right needed), a symlink elsewhere."""
    if WINDOWS:
        made = subprocess.run(['cmd', '/c', 'mklink', '/J', link, target], capture_output=True, timeout=60)
        return made.returncode == 0
    os.symlink(target, link, target_is_directory=True)
    return True


def main():
    tmp = tempfile.mkdtemp(prefix='mie-q-')
    if not WINDOWS:
        os.chmod(tmp, 0o700)
    endpoint = (r'\\.\pipe\DexmondMIE.quarantine.%d' % os.getpid()) if WINDOWS else os.path.join(tmp, 'service.sock')
    store = os.path.join(tmp, 'store')
    data = stage_data(os.path.join(tmp, 'data'))
    if WINDOWS:  # the worker's AppContainer must read the program folder
        subprocess.run(['icacls', os.path.dirname(os.path.abspath(SERVICE)), '/grant', '*S-1-15-2-1:(OI)(CI)(RX)'],
                       capture_output=True, timeout=120)
    service = subprocess.Popen([SERVICE, '--endpoint', endpoint, '--data', data, '--quarantine', store],
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    channel = Channel(endpoint)
    work = os.path.join(tmp, 'work')
    os.mkdir(work)
    try:
        for _ in range(600):
            code, out, _ = cli(endpoint, 'status')
            if code == 0 and json.loads(out).get('engine') != 'starting':
                break
            time.sleep(0.1)
        check('the service runs with its engine ready', code == 0 and json.loads(out).get('engine') == 'ready', out[:300])

        # ---- Q-1 ----
        f = os.path.join(work, 'plain.txt')
        content = b'A plain text file for the quarantine round trip.\n' * 50
        write(f, content)
        code, item, err = quarantine(endpoint, f)
        gone = not os.path.lexists(f)
        code2, where, err2 = restore(endpoint, item) if item else (None, None, '')
        same = where is not None and os.path.isfile(where) and sha(where) == hashlib.sha256(content).hexdigest()
        code3, out3, _ = cli(endpoint, 'quarantine', 'list')
        check('Q-1 round trip: quarantined (original gone), restored with identical bytes, item gone',
              code == 0 and gone and code2 == 0 and same_place(where, f) and same and item not in out3,
              f'(add {code} {err[:200]}; restore {code2} {where} {err2[:200]})')

        # ---- Q-2 ----
        g = os.path.join(work, 'confirm.txt')
        write(g, b'needs a yes\n' * 10)
        digest = sha(g)
        no = channel.ask('quarantine.add', {'path': g, 'sha256': digest, 'confirm': False})
        missing = channel.ask('quarantine.add', {'path': g, 'sha256': digest})
        bad_id = channel.ask('quarantine.restore', {'id': '../../etc/passwd', 'confirm': True})
        no_restore = channel.ask('quarantine.delete', {'id': '0123456789abcdef', 'confirm': False})
        check('Q-2 no confirmation, missing confirmation, a bad id: all refused; the file untouched',
              no.get('error') == 'confirmation_required' and missing.get('error') == 'bad_request'
              and bad_id.get('error') == 'bad_id' and no_restore.get('error') == 'confirmation_required'
              and sha(g) == digest, f'({no} {missing} {bad_id} {no_restore})')

        # ---- Q-3 ----
        target = os.path.join(work, 'link-target.txt')
        write(target, b'behind a link\n' * 10)
        link = os.path.join(work, 'a-link.txt')
        try:
            os.symlink(target, link)
            code, item, err = quarantine(endpoint, link)
            check('Q-3 a link at the source is refused; link and target untouched',
                  code != 0 and item is None and os.path.islink(link) and os.path.isfile(target), f'({code} {err[:200]})')
        except OSError as e:
            print(f'NOT RUN  Q-3 a link at the source: this system refused to make one ({e})')

        # ---- Q-4 ----
        h = os.path.join(work, 'taken.txt')
        write(h, b'the quarantined version\n' * 10)
        code, item, err = quarantine(endpoint, h)
        write(h, b'a new file under the same name\n')
        code2, where, err2 = restore(endpoint, item) if item else (None, None, '')
        check('Q-4 an existing name is never overwritten: restored as name.restored',
              code == 0 and code2 == 0 and same_place(where, h + '.restored') and sha(h) == hashlib.sha256(
                  b'a new file under the same name\n').hexdigest()
              and sha(where) == hashlib.sha256(b'the quarantined version\n' * 10).hexdigest(),
              f'({code} {code2} {where} {err2[:200]})')

        # ---- Q-5 ----
        d = os.path.join(work, 'dangling.txt')
        write(d, b'dangling case\n' * 10)
        code, item, err = quarantine(endpoint, d)
        nowhere = os.path.join(work, 'does-not-exist.txt')
        try:
            os.symlink(nowhere, d)
            code2, where, err2 = restore(endpoint, item) if item else (None, None, '')
            check('Q-5 a dangling link at the destination is never followed: name.restored, the link still dangling',
                  code == 0 and code2 == 0 and same_place(where, d + '.restored') and os.path.islink(d)
                  and not os.path.exists(nowhere), f'({code} {code2} {where} {err2[:200]})')
        except OSError as e:
            print(f'NOT RUN  Q-5 dangling link: this system refused to make one ({e})')

        # ---- Q-6 (S6-1) ----
        folder = os.path.join(work, 'folder')
        os.mkdir(folder)
        p = os.path.join(folder, 'inside.txt')
        write(p, b'restore through a swapped parent\n' * 10)
        code, item, err = quarantine(endpoint, p)
        moved = os.path.join(work, 'folder-moved')
        os.rename(folder, moved)
        if link_or_junction(moved, folder):
            code2, where, err2 = restore(endpoint, item) if item else (None, None, '')
            check('Q-6 S6-1: the parent swapped for a link: the restore is refused, nothing written behind it',
                  code == 0 and code2 != 0 and where is None and os.listdir(moved) == [], f'({code} {code2} {err2[:300]})')
        else:
            print('NOT RUN  Q-6: the link or junction could not be made')

        # ---- Q-7 ----
        c = os.path.join(work, 'changes.txt')
        write(c, b'the scanned version\n' * 10)
        scanned = sha(c)
        write(c, b'a later version\n' * 10)
        answer = channel.ask('quarantine.add', {'path': c, 'sha256': scanned, 'confirm': True})
        check('Q-7 changed after the scan: refused, the original untouched',
              answer.get('ok') is False and 'not the one that was scanned' in answer.get('detail', '')
              and sha(c) == hashlib.sha256(b'a later version\n' * 10).hexdigest(), f'({answer})')

        # ---- Q-8 ----
        r = os.path.join(work, 'readonly.txt')
        body = b'a read-only file\n' * 10
        write(r, body)
        os.chmod(r, stat.S_IREAD)
        code, item, err = quarantine(endpoint, r)
        code2, where, err2 = restore(endpoint, item) if item else (None, None, '')
        check('Q-8 a read-only file: quarantined and restored with identical bytes',
              code == 0 and code2 == 0 and same_place(where, r) and sha(r) == hashlib.sha256(body).hexdigest(),
              f'({code} {err[:200]}; {code2} {err2[:200]})')

        # ---- Q-9 ----
        keep = os.path.join(work, 'kept.txt')
        write(keep, b'stays in the store for the access check\n')
        code, kept_item, err = quarantine(endpoint, keep)
        if WINDOWS:
            ps = ("$a = Get-Acl -LiteralPath '%s'; $sid = [Security.Principal.SecurityIdentifier]; "
                  "'me=' + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value; "
                  "'protected=' + $a.AreAccessRulesProtected; "
                  "'owner=' + $a.GetOwner($sid).Value; "
                  "$a.Access | ForEach-Object { 'ace=' + $_.IdentityReference.Translate($sid).Value + ' ' + $_.AccessControlType }"
                  % store)
            # PowerShell 7, as the packaging tests use. Windows PowerShell 5.1 started from the CI step's pwsh
            # could not load Get-AuthenticodeSignature's module (packaging P-11d); Q-9's empty 'protected='
            # at ff60dde fits Get-Acl, from the same module, failing the same way. stderr is shown on failure.
            ran = subprocess.run(['pwsh', '-NoProfile', '-NonInteractive', '-Command', ps], capture_output=True,
                                 text=True, timeout=120)
            got = ran.stdout
            fields = [line.strip() for line in got.splitlines() if '=' in line]
            me = next((f[3:] for f in fields if f.startswith('me=')), None)
            aces = [f[4:] for f in fields if f.startswith('ace=')]
            only_user = (me is not None and 'protected=True' in fields and f'owner={me}' in fields and aces
                         and all(a == f'{me} Allow' for a in aces))
            check('Q-9 the store folder: protected, owned by the user, every entry the user\'s SID (read back)',
                  code == 0 and only_user,
                  f'({fields})' + ('' if only_user else f' rc {ran.returncode} stderr {ran.stderr[-300:]!r}'))
        else:
            st = os.lstat(store)
            files = [os.lstat(os.path.join(store, n)) for n in os.listdir(store)]
            check('Q-9 the store is 0700 and its files 0600, all the user\'s',
                  code == 0 and stat.S_IMODE(st.st_mode) == 0o700 and st.st_uid == os.getuid()
                  and files and all(stat.S_IMODE(x.st_mode) == 0o600 and x.st_uid == os.getuid() for x in files),
                  f'(store {oct(st.st_mode)}, files {[oct(x.st_mode) for x in files]})')

        # ---- Q-10 (S6-3) ----
        write(os.path.join(store, 'aaaaaaaaaaaaaaaa.json'), b'{"v": 1}')
        write(os.path.join(store, 'bbbbbbbbbbbbbbbb.qtn'), b'\x00\x01')
        listing = channel.ask('quarantine.list', {})
        damaged = {i['id']: i for i in listing.get('items', []) if i.get('damaged')}
        deleted_a = channel.ask('quarantine.delete', {'id': 'aaaaaaaaaaaaaaaa', 'confirm': True})
        deleted_b = channel.ask('quarantine.delete', {'id': 'bbbbbbbbbbbbbbbb', 'confirm': True})
        check('Q-10 S6-3: half items listed as damaged (never dropped) and deletable',
              set(damaged) == {'aaaaaaaaaaaaaaaa', 'bbbbbbbbbbbbbbbb'} and deleted_a.get('ok') and deleted_b.get('ok'),
              f'({damaged} {deleted_a} {deleted_b})')

        # ---- Q-11 ----
        gone_dir = os.path.join(work, 'will-go')
        os.mkdir(gone_dir)
        q = os.path.join(gone_dir, 'x.txt')
        write(q, b'its folder will go\n')
        code, item, err = quarantine(endpoint, q)
        shutil.rmtree(gone_dir)
        code2, where, err2 = restore(endpoint, item) if item else (None, None, '')
        still = item is not None and item in cli(endpoint, 'quarantine', 'list')[1]
        check('Q-11 the parent folder gone: the restore is refused, the item kept',
              code == 0 and code2 != 0 and where is None and still and not os.path.exists(gone_dir),
              f'({code} {code2} {err2[:200]})')

        # ---- Q-12 (Windows) ----
        if WINDOWS:
            locked = os.path.join(work, 'locked.txt')
            write(locked, b'held open by another program\n' * 10)
            before = sha(locked)
            holder = open(locked, 'rb')  # the C runtime shares read and write, not delete
            try:
                code, item, err = quarantine(endpoint, locked)
            finally:
                holder.close()
            check('Q-12 a file another program holds open: refused, the original untouched',
                  code != 0 and item is None and os.path.isfile(locked) and sha(locked) == before, f'({code} {err[:300]})')
        else:
            print('NOT RUN  Q-12: Windows only (POSIX has no sharing modes)')

        # ---- Q-13 (S6-4, Windows) ----
        if WINDOWS:
            vhd = os.path.join(tmp, 'fat.vhd')
            letter = 'Q'
            script = os.path.join(tmp, 'diskpart.txt')
            with open(script, 'w') as s:
                s.write(f'create vdisk file="{vhd}" maximum=64 type=expandable\nselect vdisk file="{vhd}"\n'
                        f'attach vdisk\ncreate partition primary\nformat fs=fat32 quick\nassign letter={letter}\n')
            made = subprocess.run(['diskpart', '/s', script], capture_output=True, text=True, timeout=300)
            fat_file = f'{letter}:\\fat.txt'
            if made.returncode != 0 or not os.path.isdir(f'{letter}:\\'):
                print(f'NOT TESTED  Q-13 S6-4: no FAT volume could be made here ({made.stdout[-300:]!r})')
            else:
                try:
                    write(fat_file, b'on a FAT volume\n' * 10)
                    before = sha(fat_file)
                    answer = channel.ask('quarantine.add', {'path': fat_file, 'sha256': before, 'confirm': True})
                    detail = answer.get('detail', '')
                    if answer.get('ok'):
                        how = answer['item'].get('removal', '')
                        check('Q-13 S6-4 FAT: quarantined, the original gone', not os.path.exists(fat_file),
                              f'(removal: {how!r})')
                    elif 'deleting it' in detail:
                        check('Q-13 S6-4 FAT: refused at the delete step with the original untouched',
                              os.path.isfile(fat_file) and sha(fat_file) == before, f'({detail[:300]})')
                    else:
                        print(f'NOT SHOWN  Q-13 S6-4: refused BEFORE the delete step ({detail[:300]}); the '
                              f'fallback was not reached')
                finally:
                    with open(script, 'w') as s:
                        s.write(f'select vdisk file="{vhd}"\ndetach vdisk\n')
                    subprocess.run(['diskpart', '/s', script], capture_output=True, timeout=300)
        else:
            print('NOT RUN  Q-13: Windows only')
        # ---- Q-14 ----
        slow = os.path.join(work, 'slow-yes.txt')
        write(slow, b'confirmed after a pause\n' * 10)
        proc = subprocess.Popen([CLI, '--endpoint', endpoint, 'quarantine', 'add', slow], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(7)
        out, err = proc.communicate(b'yes\n', timeout=300)
        check('Q-14 interactive add: "yes" typed after 7 s still quarantines',
              proc.returncode == 0 and b'quarantined as ' in out and not os.path.exists(slow),
              f'({proc.returncode} {err.decode("utf-8", "replace")[-300:]})')

        # ---- Q-15 ----
        real = os.path.join(work, 'real-folder')
        os.mkdir(real)
        via = os.path.join(work, 'via-link')
        if link_or_junction(real, via):
            reached = os.path.join(via, 'through.txt')
            write(reached, b'reached through a linked folder\n' * 10)
            code, item, err = quarantine(endpoint, reached)
            code2, where, err2 = restore(endpoint, item) if item else (None, None, '')
            in_real = same_place(where, os.path.join(real, 'through.txt')) and os.path.isfile(
                os.path.join(real, 'through.txt'))
            check('Q-15 a file reached through a linked folder: restored in the real folder',
                  code == 0 and code2 == 0 and in_real, f'({code} {code2} {where} {err2[:300]})')
        else:
            print('NOT RUN  Q-15: the link or junction could not be made')
        # ---- Q-16 (L-4) ----
        pinned = os.path.join(data, 'reputation.json')
        before = sha(pinned)
        answer = channel.ask('quarantine.add', {'path': pinned, 'sha256': before, 'confirm': True})
        check("Q-16 MIE's own data is never quarantined; the file untouched",
              answer.get('ok') is False and "own program, data or quarantine folder" in answer.get('detail', '')
              and sha(pinned) == before, f'({answer})')
    finally:
        cli(endpoint, 'shutdown')
        try:
            service.wait(timeout=30)
        except subprocess.TimeoutExpired:
            service.kill()
        shutil.rmtree(tmp, ignore_errors=True)
    print(f'quarantine_cases: {len(failures)} failed')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
