#!/usr/bin/env python3
"""Shows that pe_parity, pe_analysis_parity and archive_parity really call the keeper (reviewer
r-01, B-4454 K-2): on a normal run nothing differs, so the keeping path is never taken there.

Each test is run on a few variants against a STUB probe (a small script written here) that
answers wrongly, in two ways:
  wrong  one line per file, with a wrong answer: the test must exit 1, and its notes.jsonl must
         hold exactly as many lines as the test's own count of differing inputs, each with the
         SHA-256 of its kept file;
  fail   the same lines, then exit code 1 on every batch: every input of every batch must be
         listed with why "batch with a probe failure" (K-1), and the test must exit 1.
Linux only (the stub is a script started by its first line; the archive test compares its full
view on Linux only). Exit 0: all checks pass; 1: one failed; 2: usage.

usage: parity_keep_wiring.py REPO
"""
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile

STUB = '''#!{python}
import json, os, sys
case_dir = sys.argv[1]
for name in sorted(os.listdir(case_dir)):
    # wrong for every test: is_archive is never "stub"; parsed "stub" (pe_parity) differs from
    # True/False; pe_analysis_parity gets parsed True and no fields, so its fields differ
    parsed = True if os.environ['MIE_STUB_KIND'] == 'pe_analysis_parity' else 'stub'
    sys.stdout.write(json.dumps({{'file': name, 'is_archive': 'stub', 'parsed': parsed}}) + '\\n')
sys.exit(1 if os.environ['MIE_STUB_MODE'] == 'fail' else 0)
'''

TESTS = {
    # test: (keep variable, settings for a few variants)
    'pe_parity': ('MIE_PE_KEEP_DIFFS', {'MIE_PE_VARIANTS_PER_BASE': '1'}),
    'pe_analysis_parity': ('MIE_PE_KEEP_DIFFS', {'MIE_PE_VARIANTS_PER_BASE': '1'}),
    'archive_parity': ('MIE_ARCHIVE_KEEP_DIFFS', {'MIE_ARCHIVE_VARIANTS': '1'}),
}
CLEARED = ('MIE_PE_SEED', 'MIE_PE_TOTAL_VARIANTS', 'MIE_ARCHIVE_SEED', 'MIE_PARITY_DEADLINE_UNIX',
           'MIE_ARCHIVE_REFERENCE_OUT', 'MIE_ARCHIVE_REFERENCE_IN', 'MIE_PARITY_KEEP_MAX_BYTES',
           'MIE_PE_KEEP_DIFFS', 'MIE_ARCHIVE_KEEP_DIFFS')


def number(pattern, text):
    found = re.findall(pattern, text, re.M)
    return int(found[-1]) if found else None


def own_counts(test, text):
    """(differing inputs, all inputs) as the test itself prints them."""
    if test == 'pe_parity':
        bases, variants = number(r'^(\d+) base files, \d+ damaged variants', text), \
            number(r'^\d+ base files, (\d+) damaged variants', text)
        return number(r'^files with a difference: (\d+)$', text), (bases or 0) + (variants or 0)
    if test == 'pe_analysis_parity':
        bases, variants = number(r'^(\d+) base files, \d+ damaged variants;', text), \
            number(r'^\d+ base files, (\d+) damaged variants;', text)
        return number(r'files with any difference: (\d+)', text), (bases or 0) + (variants or 0)
    differing = number(r'^inputs with a difference: (\d+)$', text)
    known = number(r'^known KD-1, not failing \(listed\): (\d+)$', text)
    return (None if differing is None or known is None else differing + known), number(r'^inputs: (\d+)$', text)


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    if not sys.platform.startswith('linux'):
        print('NOT RUN  parity_keep_wiring: Linux only')
        return 0
    repo = os.path.abspath(sys.argv[1])
    failures = []

    def check(ok, text):
        print(('PASS  ' if ok else 'FAIL  ') + text)
        if not ok:
            failures.append(text)

    with tempfile.TemporaryDirectory(prefix='mie-keep-wiring-') as tmp:
        stub = os.path.join(tmp, 'stub-probe')
        with open(stub, 'w', encoding='ascii') as f:
            f.write(STUB.format(python=sys.executable))
        os.chmod(stub, os.stat(stub).st_mode | stat.S_IXUSR)
        for test, (keep_var, settings) in TESTS.items():
            for mode in ('wrong', 'fail'):
                folder = os.path.join(tmp, f'{test}-{mode}')
                env = {k: v for k, v in os.environ.items() if k not in CLEARED}
                env.update(settings)
                env.update({keep_var: folder, 'MIE_STUB_KIND': test, 'MIE_STUB_MODE': mode})
                done = subprocess.run([sys.executable, os.path.join(repo, 'engine', 'tests', f'{test}.py'), stub, repo],
                                      env=env, capture_output=True, text=True, errors='replace', timeout=1500)
                text = done.stdout + done.stderr
                differing, inputs = own_counts(test, text)
                try:
                    with open(os.path.join(folder, 'notes.jsonl'), encoding='utf-8') as f:
                        notes = [json.loads(line) for line in f]
                except OSError:
                    notes = []
                label = f'{test} ({mode} stub)'
                print(f'{label}: exit {done.returncode}; the test counts {differing} differing of {inputs} inputs; '
                      f'notes.jsonl {len(notes)} lines')
                check(done.returncode == 1, f'{label}: the test exits 1')
                check(bool(differing) and bool(inputs), f'{label}: the test printed its counts and found differences')
                if mode == 'wrong':
                    check(len(notes) == differing, f'{label}: notes.jsonl lines ({len(notes)}) = the test\'s differing '
                                                   f'inputs ({differing})')
                    check(all('probe failure' not in n['why'] for n in notes), f'{label}: no batch failure named')
                else:
                    check(len(notes) == inputs, f'{label}: every input listed ({len(notes)} of {inputs})')
                    check(all('batch with a probe failure' in n['why'] for n in notes),
                          f'{label}: each line says "batch with a probe failure"')
                bad = []
                for n in notes:
                    path = os.path.join(folder, n['file'])
                    if not n['kept'] or not os.path.exists(path):
                        bad.append(n['file'])
                        continue
                    with open(path, 'rb') as f:
                        if hashlib.sha256(f.read()).hexdigest() != n['sha256']:
                            bad.append(n['file'])
                check(not bad, f'{label}: each listed input kept with its SHA-256 ({len(bad)} not)')
                summary = [line for line in text.splitlines() if line.startswith(f'{test}: ') and 'inputs listed' in line]
                check(bool(summary), f'{label}: the keeper\'s summary line is printed: {summary[-1] if summary else None}')
                if failures and failures[-1].startswith(label):
                    print('      last lines of the test:\n' + '\n'.join('      ' + s for s in text.splitlines()[-15:]))
    print(f'parity_keep_wiring: {len(failures)} failed')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
