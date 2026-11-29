#!/usr/bin/env python3
# Apache License 2.0, Copyright 2026 Dexmond Technologies Ltd.
"""Writes or checks engine/src/archive/printable_table.inc: the code points from U+0080 on
that Python 3.12.16 does NOT call printable (str.isprintable, Py_UNICODE_ISPRINTABLE: the
Unicode 15.0.0 categories Cc, Cf, Cs, Co, Cn, Zl, Zp and Zs), as ranges. The archive readers
use it to write Python's repr() of a text in int()'s "invalid literal" message, which escapes
exactly these characters (Objects/unicodeobject.c, unicode_repr).

    gen_printable_table.py --write FILE    write the table
    gen_printable_table.py --check FILE    exit 1 when FILE is not what this Python gives

Must run on Python 3.12.16; the table is a fact of its Unicode database.
"""
import argparse
import sys
import unicodedata

HEADER = ('// The code points from U+0080 on that str.isprintable() of Python {python} (Unicode {unicode})\n'
          '// calls NOT printable, as {count} ranges {{first, last}}, in order. Do not edit: CI checks\n'
          '// this file with engine/tools/gen_printable_table.py --check. Derived from the Unicode\n'
          '// Character Database; its notice is in THIRD-PARTY-NOTICES, section 7.\n')


def table():
    ranges, start = [], None
    for point in range(0x80, sys.maxunicode + 2):
        outside = point <= sys.maxunicode and not chr(point).isprintable()
        if outside and start is None:
            start = point
        elif not outside and start is not None:
            ranges.append((start, point - 1))
            start = None
    lines = [HEADER.format(python=sys.version.split()[0], unicode=unicodedata.unidata_version, count=len(ranges))]
    lines += [f'{{0x{a:06X}, 0x{b:06X}}},\n' for a, b in ranges]
    return ''.join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--write')
    group.add_argument('--check')
    args = parser.parse_args()
    if sys.version_info[:3] != (3, 12, 16) or unicodedata.unidata_version != '15.0.0':
        print(f'needs Python 3.12.16 (Unicode 15.0.0); this is {sys.version.split()[0]} '
              f'(Unicode {unicodedata.unidata_version})')
        return 2
    text = table()
    if args.write:
        with open(args.write, 'w', encoding='ascii', newline='\n') as f:
            f.write(text)
        print(f'written {args.write}: {text.count(chr(10)) - 4} ranges')
        return 0
    with open(args.check, encoding='ascii', newline='') as f:
        committed = f.read()
    if committed != text:
        print(f'{args.check} is NOT what Python {sys.version.split()[0]} gives; write it again with --write')
        old, new = committed.splitlines(), text.splitlines()
        for number, (a, b) in enumerate(zip(old, new), 1):
            if a != b:
                print(f'first difference at line {number}: file {a!r}, Python {b!r}')
                break
        else:
            print(f'the file has {len(old)} lines, Python gives {len(new)}')
        return 1
    print(f'{args.check}: same as Python {sys.version.split()[0]} gives ({text.count(chr(10)) - 4} ranges)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
