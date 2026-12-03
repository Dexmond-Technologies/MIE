#!/usr/bin/env python3
"""CI test: P2-1 (D-5). Every container format MIE does not open is named by a container_not_unpacked
finding and the result is not fully scanned, in the stage 1 profile; the parity profile has no such
finding. Opened formats (zip, tar.gz) get none.

Usage: p2_1_cases.py <mie-parity-run> <repository root>

The samples are engine/packaging/p2_1_samples.py's (harmless, made here). The package tests run the
same samples through the installed release programs. From the never_clean step on (after D-5), the
stage 1 verdict of an unopened container is "NOT FULLY SCANNED" (never CLEAN); one with a real finding
keeps its verdict; the parity profile never shows that verdict.
"""
import json
import os
import subprocess
import sys
import tempfile

PARITY_RUN, REPO = sys.argv[1], os.path.abspath(sys.argv[2])
sys.path.insert(0, os.path.join(REPO, 'engine', 'packaging'))
from p2_1_samples import check_results, make_samples  # noqa: E402


def run(table, rules, corpus, tmp, label):
    out, details = os.path.join(tmp, label + '.jsonl'), os.path.join(tmp, label + '.details.jsonl')
    done = subprocess.run([PARITY_RUN, '--corpus', corpus, '--out', out, '--details', details, '--rules', rules,
                           '--reputation', os.path.join(REPO, 'data', 'reputation.json'), '--scoring', table],
                          capture_output=True, text=True, timeout=600)
    if done.returncode != 0:
        raise RuntimeError(f'mie-parity-run ({label}) failed: {done.stderr[-500:]}')
    results = {}
    with open(details, encoding='utf-8') as f:
        for line in f:
            if line.strip():
                record = json.loads(line)
                results[record['path']] = {'categories': sorted({x['category'] for x in record['findings']}),
                                           'descriptions': [x['description'] for x in record['findings']],
                                           'state': record['state'], 'verdict': record['verdict']}
    return results


def main():
    data = os.path.join(REPO, 'engine', 'data')
    with tempfile.TemporaryDirectory(prefix='mie-p21-') as tmp:
        corpus = os.path.join(tmp, 'samples')
        expected = make_samples(corpus)
        stage1 = run(os.path.join(data, 'scoring.stage1.json'), os.path.join(data, 'rules-stage1'), corpus, tmp, 'stage1')
        parity = run(os.path.join(data, 'scoring.reference.json'), os.path.join(REPO, 'rules'), corpus, tmp, 'parity')
    problems = check_results(expected, stage1, never_clean=True)
    for name, result in sorted(stage1.items()):
        print(f"stage 1  {name}: {result['state']} {result['verdict']!r} {result['categories']}")
    leaked = [n for n, r in parity.items() if 'container_not_unpacked' in r['categories']
              or r['verdict'] == 'NOT FULLY SCANNED']
    if leaked:
        problems.append(f'the parity profile gave container_not_unpacked for {leaked}')
    for p in problems:
        print('FAIL  ' + p)
    print(f"p2_1_cases: {'PASS' if not problems else str(len(problems)) + ' failed'} "
          f"({len(expected)} samples, {sum(1 for k in expected.values() if k)} unopened)")
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
