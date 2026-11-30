#!/usr/bin/env python3
"""CI test: D-6 (F-14; the fix branch's reputation.PROTECTED_MALICIOUS at 79561d1). A reputation list
that names the EICAR test file as TRUSTED (and not as malicious) must not make it CLEAN in the stage 1
profile; the parity profile follows the reference and trusts it.

Usage: d6_cases.py <mie-parity-run> <repository root>

The EICAR test file is made here from two halves (no file of the repository holds it whole). The
trusted list gives its digest in upper case, which the engine lower-cases at load (reputation._load),
and the second protected digest too.
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile

PARITY_RUN, REPO = sys.argv[1], os.path.abspath(sys.argv[2])
EICAR = ('X5O!P%@AP[4\\PZX54(P^)7CC)7}$' + 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*').encode('ascii')
EICAR_SHA256 = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f'
SECOND = '131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267'


def verdict_of(table, rules, corpus, reputation, tmp, label):
    out, details = os.path.join(tmp, label + '.jsonl'), os.path.join(tmp, label + '.details.jsonl')
    done = subprocess.run([PARITY_RUN, '--corpus', corpus, '--out', out, '--details', details, '--rules', rules,
                           '--reputation', reputation, '--scoring', table], capture_output=True, text=True,
                          timeout=600)
    if done.returncode != 0:
        raise RuntimeError(f'mie-parity-run ({label}) failed: {done.stderr[-500:]}')
    with open(details, encoding='utf-8') as f:
        record = json.loads(next(x for x in f if x.strip()))
    return record['verdict']


def main():
    failures = []
    if hashlib.sha256(EICAR).hexdigest() != EICAR_SHA256:
        print('FAIL  the file made here is not the EICAR test file')
        return 1
    data = os.path.join(REPO, 'engine', 'data')
    with tempfile.TemporaryDirectory(prefix='mie-d6-') as tmp:
        corpus = os.path.join(tmp, 'files')
        os.mkdir(corpus)
        with open(os.path.join(corpus, 'eicar.com'), 'wb') as f:
            f.write(EICAR)
        reputation = os.path.join(tmp, 'reputation.json')
        with open(reputation, 'w', encoding='utf-8') as f:
            json.dump({'malicious': {}, 'trusted': {EICAR_SHA256.upper(): 'user-trusted', SECOND: 'user-trusted'}}, f)
        stage1 = verdict_of(os.path.join(data, 'scoring.stage1.json'), os.path.join(data, 'rules-stage1'), corpus,
                            reputation, tmp, 'stage1')
        parity = verdict_of(os.path.join(data, 'scoring.reference.json'), os.path.join(REPO, 'rules'), corpus,
                            reputation, tmp, 'parity')
    print(f'EICAR listed as trusted: stage 1 {stage1!r}, parity {parity!r}')
    if stage1 == 'CLEAN':
        failures.append('stage 1 trusted the EICAR digest')
    if parity != 'CLEAN':
        failures.append('parity did not follow the reference (a trusted hash is CLEAN at once)')
    for x in failures:
        print('FAIL  ' + x)
    print(f"d6_cases: {'PASS' if not failures else str(len(failures)) + ' failed'}")
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
