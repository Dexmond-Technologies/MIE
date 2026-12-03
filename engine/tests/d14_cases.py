#!/usr/bin/env python3
"""CI test: D-14, real overlay detection, through the scoring tables and rules (mie-parity-run).

Usage: d14_cases.py <mie-parity-run> <repository root>

Harmless executables made here (headers and one section of 'A' bytes, nothing runnable), each with
data appended after the last section:
  none.exe        no overlay                          -> no overlay finding in either profile
  text8k.exe      8 KiB of text                       -> none (under 1 MiB, low entropy)
  noise64k.exe    64 KiB of high-entropy bytes        -> stage 1: overlay_high_entropy only
  noise2m.exe     2 MiB of high-entropy bytes         -> stage 1: pe_overlay and overlay_high_entropy
In the stage 1 profile the overlay finding's text must name the exact overlay size; the parity
profile (the reference, which never sees an overlay) must give no overlay finding for any file.
The high-entropy bytes are a SHA-256 chain: fixed, not random, about 8 bits per byte.
"""
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile

PARITY_RUN, REPO = sys.argv[1], os.path.abspath(sys.argv[2])


def make_pe():
    """A minimal PE32+ image: headers of 0x200 bytes and one section of 0x200 bytes of 'A'."""
    dos = bytearray(0x80)
    dos[0:2] = b'MZ'
    struct.pack_into('<I', dos, 0x3C, 0x80)
    coff = struct.pack('<HHIIIHH', 0x8664, 1, 0, 0, 0, 240, 0x22)
    optional = bytearray(240)
    struct.pack_into('<H', optional, 0, 0x20B)
    struct.pack_into('<I', optional, 16, 0x1000)               # entry point
    struct.pack_into('<II', optional, 32, 0x1000, 0x200)       # section and file alignment
    struct.pack_into('<I', optional, 56, 0x2000)               # size of image
    struct.pack_into('<I', optional, 60, 0x200)                # size of headers
    struct.pack_into('<H', optional, 68, 3)                    # subsystem
    struct.pack_into('<I', optional, 108, 16)                  # number of directories
    section = struct.pack('<8sIIIIIIHHI', b'.text', 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    headers = bytes(dos) + b'PE\0\0' + coff + bytes(optional) + section
    return headers.ljust(0x200, b'\0') + b'A' * 0x200


def noise(size):
    out, block = bytearray(), b'MIE D-14 test'
    while len(out) < size:
        block = hashlib.sha256(block).digest()
        out += block
    return bytes(out[:size])


CASES = {  # name: (overlay bytes, pe_overlay expected, overlay_high_entropy expected)
    'none.exe': (b'', False, False),
    'text8k.exe': ((b'A plain text appended to a test program. ' * 200)[:8192], False, False),
    'noise64k.exe': (noise(64 * 1024), False, True),
    'noise2m.exe': (noise(2 * 1024 * 1024), True, True),
}


def findings(table, rules, corpus, tmp, label):
    out, details = os.path.join(tmp, label + '.jsonl'), os.path.join(tmp, label + '.details.jsonl')
    done = subprocess.run([PARITY_RUN, '--corpus', corpus, '--out', out, '--details', details, '--rules', rules,
                           '--reputation', os.path.join(REPO, 'data', 'reputation.json'), '--scoring', table],
                          capture_output=True, text=True, timeout=600)
    if done.returncode != 0:
        raise RuntimeError(f'mie-parity-run ({label}) failed: {done.stderr[-500:]}')
    result = {}
    with open(details, encoding='utf-8') as f:
        for line in f:
            if line.strip():
                record = json.loads(line)
                result[record['path']] = [(x['category'], x['description']) for x in record['findings']]
    return result


def main():
    failures = []
    data = os.path.join(REPO, 'engine', 'data')
    pe = make_pe()
    with tempfile.TemporaryDirectory(prefix='mie-d14-') as tmp:
        corpus = os.path.join(tmp, 'files')
        os.mkdir(corpus)
        for name, (overlay, _, _) in CASES.items():
            with open(os.path.join(corpus, name), 'wb') as f:
                f.write(pe + overlay)
        stage1 = findings(os.path.join(data, 'scoring.stage1.json'), os.path.join(data, 'rules-stage1'), corpus, tmp,
                          'stage1')
        parity = findings(os.path.join(data, 'scoring.reference.json'), os.path.join(REPO, 'rules'), corpus, tmp,
                          'parity')
    for name, (overlay, want_overlay, want_entropy) in CASES.items():
        got = stage1.get(name, [])
        categories = {c for c, _ in got}
        print(f'stage 1  {name}: {sorted(categories)}')
        if ('pe_overlay' in categories) != want_overlay:
            failures.append(f'{name}: pe_overlay {"missing" if want_overlay else "unexpected"}')
        if ('overlay_high_entropy' in categories) != want_entropy:
            failures.append(f'{name}: overlay_high_entropy {"missing" if want_entropy else "unexpected"}')
        if want_overlay and not any(c == 'pe_overlay' and f'({len(overlay) // (1024 * 1024)} MB appended' in d
                                    for c, d in got):
            failures.append(f'{name}: the pe_overlay text does not name {len(overlay) // (1024 * 1024)} MB')
        if want_entropy and not any(c == 'overlay_high_entropy' and f'PE overlay ({len(overlay)} bytes,' in d
                                    for c, d in got):
            failures.append(f'{name}: the overlay_high_entropy text does not name {len(overlay)} bytes')
        leaked = {c for c, _ in parity.get(name, [])} & {'pe_overlay', 'overlay_high_entropy'}
        if leaked:
            failures.append(f'{name}: the parity profile gave {sorted(leaked)}')
    for x in failures:
        print('FAIL  ' + x)
    print(f"d14_cases: {'PASS' if not failures else str(len(failures)) + ' failed'} ({len(CASES)} files)")
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
