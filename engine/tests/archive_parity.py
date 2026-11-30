#!/usr/bin/env python3
# Compares MIE's zip and tar readers, which are ported to C++ from CPython 3.12.16 (PSF License;
# notice in THIRD-PARTY-NOTICES), with the Python reference. This test contains no CPython code.
# Apache License 2.0, Copyright 2026 Dexmond Technologies Ltd.
#
"""CI test: the C++ zip and tar readers give what the Python reference gives (reviewer's
ruling M-4c, board B-3619).

Usage: archive_parity.py <path to mie-archive-probe> <repository root>

Reference side: an Engine built as engine/tools/parity/run_reference.py builds it (copies of
rules/ and data/reputation.json), then for every input, as Engine._scan_archive does:
    engine._is_archive(path)
    engine._extract_safely(path, <fresh temp folder>, {'members': 200, 'bytes': 512 MiB})
C++ side: mie-archive-probe over the same folder (parity profile, a fresh budget per file).
Compared per input: is_archive; the member list in order (name, the path below the temp
folder, size, SHA-256 of the extracted bytes); the coverage reasons in order; complete.
Names and reasons are compared as bytes (hex), text encoded as UTF-8 with surrogateescape.

Inputs, all generated here (harmless text and filler; no code, no malware):
  - every file of parity set S (engine/tools/parity/make_set_s.py, the --no-large set),
  - archives built here by hand, one per behaviour named in ARCHIVE_SPEC.md (see zip_bases,
    tar_bases, compressed_bases, other_bases),
  - damaged variants of all of them with the seed printed below: byte flips near the start,
    near the end and anywhere, extreme values, truncations (also at 512-byte borders), bytes
    added in front and behind, zeroed windows, repeated pieces. At least 2,000 variants.

The reference writes real files, so "which path a member lands on" is a fact of the file
system. That part is defined on Linux (ARCHIVE_SPEC.md section 7). On other systems this
test compares is_archive only and checks that the probe gives one valid line per input.

Exit code 1 on any difference. Known differences are listed in ARCHIVE_SPEC.md; this test
does not hide them.

Behind the variants come fixed cases for KD-1 (ARCHIVE_SPEC.md section 9, liblzma memory limit
256 MiB): a zip lzma member whose dictionary is exactly the limit (must give what the reference
gives), and "KD-1 check" cases over it, each of which must differ from the reference in exactly
the KD-1 way (see kd1_explains); one that does not is a difference. Likewise "KD-4 check" cases
(a number with U+0085 or U+00A0, white space beyond ASCII: see kd4_explains), and fixed tar cases
for the text of int()'s error. They come last so that the numbers and contents of the variants
of a seed stay what they were.

Every difference is printed with the input's SHA-256, and for a zip with the dictionary size of
each lzma member. A difference that kd1_explains proves to be exactly KD-1 (member, dictionary,
the reason and its position as the reference's code gives it, the C++ result not complete) is
printed as "KNOWN KD-1" with the input's SHA-256 and the dictionary size, and does not fail the
test (reviewer r-01's ruling of 2026-11-29); their number is printed at the end, also when 0.
Every other difference fails. No other known difference is treated this way.

Settings (environment):
  MIE_ARCHIVE_SEED       seed of the generator (default 20261123)
  MIE_ARCHIVE_VARIANTS   least number of damaged variants in all (default 2000)
  MIE_ARCHIVE_KEEP_DIFFS a folder: every differing input (and every KNOWN KD-1 input) is listed
                         in notes.jsonl there (name, what was done, SHA-256, kd1, kept) and copied
                         until the cap (parity_keep.py, MIE_PARITY_KEEP_MAX_BYTES, default 256 MiB)
"""
import bz2
import gc
import gzip
import hashlib
import io
import json
import lzma
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
import zlib

PROBE, REPO = sys.argv[1], os.path.abspath(sys.argv[2])
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, 'engine', 'tools', 'parity'))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import parity_keep  # noqa: E402  every differing input listed with its SHA-256 and kept (r-01, B-4448)
SEED = int(os.environ.get('MIE_ARCHIVE_SEED', '20261123'))
MIN_VARIANTS = int(os.environ.get('MIE_ARCHIVE_VARIANTS', '2000'))
BATCH_FILES = 300
LINUX = sys.platform.startswith('linux')
# The reference is the Linux one (reviewer's ruling B-3627). On Linux the reference's answers
# can be written to a file (MIE_ARCHIVE_REFERENCE_OUT); on another system that file
# (MIE_ARCHIVE_REFERENCE_IN) replaces the local Python, whose zipfile/tarfile may be another
# version, and every field is compared. An input whose bytes differ between the two systems
# (the compression libraries of the two Pythons may pack differently) is counted and not compared.
REFERENCE_OUT = os.environ.get('MIE_ARCHIVE_REFERENCE_OUT', '')
REFERENCE_IN = '' if LINUX else os.environ.get('MIE_ARCHIVE_REFERENCE_IN', '')
REFERENCE_ONLY = PROBE == '--reference-only'


# Nightly wall-time cap (MIE_PARITY_DEADLINE_UNIX, seconds since 1970, UTC): when it has passed, no
# new batch is started; what was compared is reported, with the count, and the test ends with
# exit code 3 ("stopped at the deadline") unless something differed or failed (then 1).
DEADLINE = float(os.environ.get('MIE_PARITY_DEADLINE_UNIX', '0') or 0)


def deadline_passed():
    return DEADLINE > 0 and time.time() >= DEADLINE


def deadline_text():
    return time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(DEADLINE))
FIELDS = ('is_archive', 'members', 'reasons_hex', 'complete')
TEXT = b'The garden needs water on Tuesday.\r\n' * 8
MIB = 1024 * 1024
LZMA_LIMIT = 256 * MIB  # Options::lzma_memory_limit, engine/include/mie/archive.hpp (KD-1)
KEEP_DIR = os.environ.get('MIE_ARCHIVE_KEEP_DIFFS', '')


# ---- zip, written by hand so that every field can be set ------------------------------------

def pack_member(method, data):
    if method == 8:
        c = zlib.compressobj(9, zlib.DEFLATED, -15)
        return c.compress(data) + c.flush()
    if method == 12:
        return bz2.compress(data)
    if method == 14:
        c = zipfile.LZMACompressor()
        return c.compress(data) + c.flush()
    return data


def zip_file(entries, comment=b'', zip64=False, gap=b'', comment_length=None):
    """entries: dicts with name, data and optional method, flags, local_flags, version,
    local_name, extra, local_extra, comment, crc, csize, usize, offset, descriptor, packed."""
    body, central = bytearray(), bytearray()
    for e in entries:
        name, data, method = e['name'], e.get('data', b''), e.get('method', 0)
        packed = e.get('packed', None)
        packed = pack_member(method, data) if packed is None else packed
        crc = e.get('crc', zlib.crc32(data) & 0xFFFFFFFF)
        csize, usize = e.get('csize', len(packed)), e.get('usize', len(data))
        flags, version = e.get('flags', 0), e.get('version', 20)
        local_name, local_extra = e.get('local_name', name), e.get('local_extra', b'')
        offset = len(body)
        body += struct.pack('<4sHHHHHIIIHH', b'PK\x03\x04', version, e.get('local_flags', flags), method, 0, 0x5B77,
                            crc, csize & 0xFFFFFFFF, usize & 0xFFFFFFFF, len(local_name), len(local_extra))
        body += local_name + local_extra + packed
        if e.get('descriptor'):
            body += struct.pack('<4sIII', b'PK\x07\x08', crc, csize & 0xFFFFFFFF, usize & 0xFFFFFFFF)
        body += gap
        extra, member_comment = e.get('extra', b''), e.get('comment', b'')
        central += struct.pack('<4sHHHHHHIIIHHHHHII', b'PK\x01\x02', version | (3 << 8), version, flags, method, 0,
                               0x5B77, crc, csize & 0xFFFFFFFF, usize & 0xFFFFFFFF, len(name), len(extra),
                               len(member_comment), 0, 0, 0o644 << 16, e.get('offset', offset) & 0xFFFFFFFF)
        central += name + extra + member_comment
    count, cd_offset = len(entries), len(body)
    out = bytes(body) + bytes(central)
    if zip64:
        record_at = len(out)
        out += struct.pack('<4sQHHIIQQQQ', b'PK\x06\x06', 44, 45, 45, 0, 0, count, count, len(central), cd_offset)
        out += struct.pack('<4sIQI', b'PK\x06\x07', 0, record_at, 1)
        out += struct.pack('<4sHHHHIIH', b'PK\x05\x06', 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, len(comment))
    else:
        out += struct.pack('<4sHHHHIIH', b'PK\x05\x06', 0, 0, count & 0xFFFF, count & 0xFFFF, len(central),
                           cd_offset, len(comment) if comment_length is None else comment_length)
    return out + comment


def E(name, data=TEXT, **more):
    entry = {'name': name if isinstance(name, bytes) else name.encode('utf-8'), 'data': data}
    entry.update(more)
    return entry


def zip_bases():
    other = b'A second text, different from the first.\r\n' * 5
    deflated = pack_member(8, TEXT * 40)
    spoiled = bytearray(deflated)
    spoiled[len(spoiled) // 2] ^= 0x55
    crc_name = zlib.crc32(b'plain.txt') & 0xFFFFFFFF
    unicode_path = lambda payload, crc=crc_name: struct.pack('<HHBI', 0x7075, 5 + len(payload), 1, crc) + payload
    zip64_extra = struct.pack('<HHQQ', 1, 16, len(TEXT), len(TEXT))
    bases = {
        'stored': zip_file([E('a.txt'), E('dir/b.txt', other)]),
        'deflated': zip_file([E('a.txt', TEXT * 40, method=8), E('b.txt', other, method=8)]),
        'bzip2': zip_file([E('a.txt', TEXT * 40, method=12), E('b.txt', other, method=12)]),
        'lzma': zip_file([E('a.txt', TEXT * 40, method=14, flags=2), E('b.txt', other, method=14)]),
        'mixed_methods': zip_file([E('a', method=0), E('b', method=8), E('c', method=12), E('d', method=14)]),
        'no_entries': zip_file([]),
        'empty_member': zip_file([E('empty.txt', b''), E('a.txt')]),
        'empty_member_deflated': zip_file([E('empty.txt', b'', method=8)]),
        'folders': zip_file([E('dir/', b''), E('dir/a.txt'), E('other/', b'')]),
        'folder_with_data': zip_file([E('dir/', TEXT)]),
        'same_name_twice': zip_file([E('a.txt', TEXT), E('a.txt', other)]),
        'same_name_three': zip_file([E('a.txt', TEXT), E('b.txt', other), E('a.txt', b'third'), E('a.txt', other)]),
        'same_file_other_spelling': zip_file([E('x.txt', TEXT), E('a/../x.txt', other), E('./x.txt', b'3'),
                                              E('a//b.txt', TEXT), E('a/b.txt', other)]),
        'same_name_last_fails': zip_file([E('a.txt', TEXT), E('a.txt', other, crc=1)]),
        'climbs_out': zip_file([E('../evil.txt'), E('a/../../evil.txt'), E('ok.txt', other)]),
        'absolute': zip_file([E('/etc/evil.txt'), E('ok.txt', other)]),
        'empty_name': zip_file([E(b''), E('ok.txt', other)]),
        'dot_names': zip_file([E('.'), E('a/.', other), E('a/..', other), E('ok.txt', other)]),
        'file_then_folder': zip_file([E('a'), E('a/b.txt', other)]),
        'folder_then_file': zip_file([E('a/b.txt'), E('a', other)]),
        'file_above_two_folders': zip_file([E('a'), E('a/b/c.txt', other)]),
        'name_255': zip_file([E('n' * 255), E('m' * 255 + '/x.txt', other)]),
        'name_256': zip_file([E('n' * 256), E('m' * 256 + '/x.txt', other), E('ok.txt')]),
        'path_too_long': zip_file([E('/'.join(['d' * 200] * 21) + '/x.txt'), E('/'.join(['e' * 200] * 20) + '/y.txt'),
                                   E('ok.txt')]),
        'nul_in_name': zip_file([E(b'a\x00b.txt'), E(b'\x00hidden', other)]),
        'cp437_name': zip_file([E(bytes(range(0x80, 0x100)) + b'.txt'), E(b'caf\x82.txt', other)]),
        'utf8_name': zip_file([E('café/日本.txt', flags=0x800)]),
        'utf8_name_invalid': zip_file([E('ok.txt'), E(b'bad\xff\xfe.txt', flags=0x800)]),
        'utf8_name_cut': zip_file([E(b'bad\xe6\x97', flags=0x800)]),
        'utf8_local_invalid': zip_file([E(b'bad\xc3\x28.txt', local_flags=0x800), E('ok.txt')]),
        'local_name_differs': zip_file([E('a.txt', local_name=b'b.txt'), E('ok.txt', other)]),
        'unicode_path_field': zip_file([E('plain.txt', extra=unicode_path('real/über.txt'.encode('utf-8')))]),
        'unicode_path_wrong_crc': zip_file([E('plain.txt', extra=unicode_path(b'other.txt', 7))]),
        'unicode_path_invalid': zip_file([E('plain.txt', extra=unicode_path(b'\xff\xff'))]),
        'unicode_path_short': zip_file([E('plain.txt', extra=struct.pack('<HHB', 0x7075, 1, 1))]),
        'zip64': zip_file([E('a.txt', extra=zip64_extra, csize=0xFFFFFFFF, usize=0xFFFFFFFF), E('b.txt', other)],
                          zip64=True),
        'zip64_field_missing': zip_file([E('a.txt', extra=struct.pack('<HHQ', 1, 8, len(TEXT)), csize=0xFFFFFFFF,
                                           usize=0xFFFFFFFF)]),
        'extra_runs_out': zip_file([E('a.txt', extra=struct.pack('<HH', 0x9999, 50) + b'xy')]),
        'comment': zip_file([E('a.txt')], comment=b'An archive comment.'),
        'comment_holds_end_signature': zip_file([E('a.txt')], comment=b'xxPK\x05\x06' + b'\x00' * 30),
        'comment_longer_than_said': zip_file([E('a.txt')], comment=b'c' * 40, comment_length=10),
        'many_extras': zip_file([E(f'f{i}.txt', extra=struct.pack('<HH', 0x9999, 600) + b'e' * 600,
                                   comment=b'c' * 300) for i in range(6)]),
        'descriptor': zip_file([E('a.txt', flags=8, descriptor=True), E('b.txt', other, flags=8, descriptor=True)]),
        'gap_between_members': zip_file([E('a.txt'), E('b.txt', other)], gap=b'gap!'),
        'after_other_data': b'#!/bin/sh\necho stub\n' * 30 + zip_file([E('a.txt'), E('b.txt', other)]),
        'data_behind': zip_file([E('a.txt')]) + b'trailing bytes after the end record',
        'encrypted': zip_file([E('a.txt', flags=1), E('ok.txt', other)]),
        'flag_bit_5': zip_file([E('a.txt', flags=0x20), E('ok.txt', other)]),
        'flag_bit_6': zip_file([E('a.txt', flags=0x40), E('ok.txt', other)]),
        'method_9': zip_file([E('a.txt', method=9), E('ok.txt', other)]),
        'method_99': zip_file([E('a.txt', method=99), E('ok.txt', other)]),
        'version_64': zip_file([E('ok.txt', other), E('a.txt', version=64)]),
        'crc_wrong': zip_file([E('a.txt', crc=0x12345678), E('ok.txt', other)]),
        'size_said_smaller': zip_file([E('a.txt', usize=10, crc=zlib.crc32(TEXT[:10])), E('b.txt', TEXT, method=8,
                                         usize=10, crc=zlib.crc32(TEXT[:10]))]),
        'size_said_larger': zip_file([E('a.txt', usize=len(TEXT) + 50), E('b.txt', TEXT, method=8,
                                        usize=len(TEXT) + 50)]),
        'compressed_size_past_end': zip_file([E('a.txt', csize=10 ** 6)]),
        'member_over_size_limit': zip_file([E('big.bin', usize=65 * MIB), E('ok.txt', other)]),
        'members_201': zip_file([E(f'f{i:03d}.txt', b'line\r\n') for i in range(201)]),
        'two_entries_one_header': zip_file([E('a.txt'), E('a.txt', offset=0)]),
        'entry_inside_another': zip_file([E('a.txt', TEXT * 4), E('b.txt', other, offset=40)]),
        'offset_past_end': zip_file([E('a.txt', offset=10 ** 7), E('ok.txt', other)]),
        'deflate_spoiled': zip_file([E('a.txt', TEXT * 40, method=8, packed=bytes(spoiled)), E('ok.txt', other)]),
        'deflate_then_more': zip_file([E('a.txt', TEXT * 40, method=8, packed=deflated + b'more bytes')]),
        'deflate_cut': zip_file([E('a.txt', TEXT * 40, method=8, packed=deflated[:len(deflated) // 2])]),
        'bzip2_cut': zip_file([E('a.txt', TEXT * 40, method=12, packed=pack_member(12, TEXT * 40)[:40])]),
        'lzma_bad_properties': zip_file([E('a.txt', method=14, packed=b'\x09\x04\x05\x00\xff\xff\xff\xff\xff' + b'x' * 20)]),
        'lzma_header_only': zip_file([E('a.txt', method=14, packed=b'\x09\x04\x05')]),
        'no_size_but_data': zip_file([E('a.txt', usize=0, crc=0), E('b.txt', TEXT, method=8, usize=0, crc=0)]),
        'zip_inside_zip': zip_file([E('inner.zip', zip_file([E('a.txt')])), E('inner.tar', b'\x00' * 1024)]),
    }
    return {'zip_' + key: value for key, value in bases.items()}


# ---- tar, written by hand ---------------------------------------------------------------------

def tar_header(name=b'file.txt', size=0, kind=b'0', prefix=b'', link=b'', size_field=None, checksum=None,
               magic=b'ustar\x0000', signed=False):
    if not isinstance(name, bytes):
        name = name.encode('utf-8')
    head = bytearray(512)
    head[0:len(name[:100])] = name[:100]
    head[100:108], head[108:116], head[116:124] = b'0000644\x00', b'0000000\x00', b'0000000\x00'
    head[124:136] = size_field if size_field is not None else b'%011o\x00' % size
    head[136:148] = b'14707023200\x00'
    head[156:157] = kind
    head[157:157 + len(link[:100])] = link[:100]
    head[257:265] = magic
    head[345:345 + len(prefix[:155])] = prefix[:155]
    head[148:156] = b' ' * 8
    total = sum(b - 256 if (signed and b > 127) else b for b in head)
    head[148:156] = (b'%06o\x00 ' % (total & 0o777777)) if checksum is None else checksum
    return bytes(head)


def blocks(data):
    return data + b'\x00' * ((-len(data)) % 512)


def member(name, data=TEXT, **more):
    return tar_header(name, len(data), **more) + blocks(data)


END = b'\x00' * 1024


def pax(records, kind=b'x'):
    body = b''
    for key, value in records:
        key = key if isinstance(key, bytes) else key.encode('utf-8')
        value = value if isinstance(value, bytes) else value.encode('utf-8')
        length = len(key) + len(value) + 3
        length += len(str(length + len(str(length))))
        body += b'%d %s=%s\n' % (length, key, value)
    return tar_header(b'././@PaxHeader', len(body), kind) + blocks(body)


def long_name(name, kind=b'L'):
    data = name + b'\x00'
    return tar_header(b'././@LongLink', len(data), kind, magic=b'ustar  \x00') + blocks(data)


def python_tar(fmt, names):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w', format=fmt) as tf:
        for index, name in enumerate(names):
            info = tarfile.TarInfo(name)
            data = TEXT * (index + 1)
            info.size, info.mtime, info.mode = len(data), 1763856000, 0o644
            tf.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def tar_bases():
    other = b'A second text, different from the first.\r\n' * 5
    sparse_text = b'%d\n%d\n%d\n' % (1, 0, len(TEXT))
    old_sparse = bytearray(tar_header(b'sparse.bin', len(TEXT), b'S', magic=b'ustar  \x00'))
    old_sparse[386:398], old_sparse[398:410] = b'%011o\x00' % 512, b'%011o\x00' % len(TEXT)
    old_sparse[483:495] = b'%011o\x00' % (512 + len(TEXT))
    old_sparse[148:156] = b' ' * 8
    old_sparse[148:156] = b'%06o\x00 ' % sum(old_sparse)
    bases = {
        'ustar': python_tar(tarfile.USTAR_FORMAT, ['a.txt', 'dir/b.txt', 'dir/sub/c.txt']),
        'pax_format': python_tar(tarfile.PAX_FORMAT, ['a.txt', 'long/' + 'n' * 150 + '.txt', 'café/日本.txt']),
        'gnu_format': python_tar(tarfile.GNU_FORMAT, ['a.txt', 'long/' + 'n' * 150 + '.txt']),
        'empty': END,
        'one_zero_block': b'\x00' * 512,
        'zero_block_then_data': b'\x00' * 512 + member('a.txt') + END,
        'zero_block_then_text': b'\x00' * 512 + TEXT,
        'zeros_over_limit': b'\x00' * (MIB + 2048),
        'no_end_blocks': member('a.txt') + member('b.txt', other),
        'one_end_block': member('a.txt') + b'\x00' * 512,
        'kinds': (tar_header('d/', 0, b'5') + member('d/a.txt') + tar_header('link', 0, b'2', link=b'd/a.txt') +
                  tar_header('hard', 0, b'1', link=b'd/a.txt') + tar_header('pipe', 0, b'6') +
                  tar_header('dev', 0, b'3') + member('contiguous', other, kind=b'7') +
                  member('unknown', other, kind=b'Z') + END),
        'link_with_size': tar_header('link', 700, b'2', link=b'x') + member('after.txt') + END,
        'same_name_twice': member('a.txt') + member('a.txt', other) + END,
        'same_name_other_spelling': member('x.txt') + member('./x.txt', other) + member('a/../x.txt', b'3') + END,
        'file_then_folder': member('a') + member('a/b.txt', other) + END,
        'folder_then_file': member('a/b.txt') + member('a', other) + END,
        'file_above_two_folders': member('a') + member('a/b/c.txt', other) + END,
        'climbs_out': member('../evil.txt') + member('a/../../evil.txt') + member('ok.txt', other) + END,
        'absolute': member('/etc/evil.txt') + member('ok.txt', other) + END,
        'empty_name': member(b'') + member('ok.txt', other) + END,
        'dot_names': member('.') + member('a/.', other) + member('ok.txt', other) + END,
        'old_folder_form': tar_header('olddir/', 0, b'\x00', magic=b'\x00' * 8) + member('olddir/a.txt') + END,
        'file_name_ends_in_slash': member('a/') + member('b//', other) + END,
        'prefix_field': member('name.txt', prefix=b'pre/fix') + member('n2.txt', other, prefix=b'p' * 155) + END,
        'name_100': member('n' * 100) + member('m' * 99, other) + END,
        'name_256_parts': member('n' * 100, prefix=b'p' * 155) + member('ok.txt') + END,
        'padding_not_zero': tar_header('a.txt', len(TEXT)) + TEXT + b'X' * ((-len(TEXT)) % 512) + END,
        'data_behind': member('a.txt') + END + b'bytes after the end blocks',
        'member_cut': (member('a.txt') + member('b.txt', other * 30))[:-700],
        'header_cut': member('a.txt') + member('b.txt', other)[:300],
        'checksum_wrong_second': member('a.txt') + member('b.txt', other, checksum=b'0000000\x00') + member('c.txt') + END,
        'checksum_wrong_first': member('a.txt', checksum=b'0000000\x00') + END,
        'checksum_signed': member(b'caf\xe9\xff.txt', signed=True) + member('ok.txt', other) + END,
        'raw_bytes_in_names': member(b'\xff\xfe\x80name.txt') + member(b'dir\xc3/\xe6\x97.txt', other) + END,
        'size_base_256': tar_header('a.txt', size_field=b'\x80' + (len(TEXT)).to_bytes(11, 'big')) + blocks(TEXT) + END,
        'size_base_256_negative': member('a.txt') + tar_header('neg.txt', size_field=b'\xff' * 12) + END,
        'size_base_256_huge': member('a.txt') + tar_header('huge.txt', size_field=b'\x80' + b'\x7f' * 11) + END,
        'size_forms': (tar_header('a.txt', size_field=b'   440     \x00') + blocks(TEXT) +
                       tar_header('b.txt', size_field=b'0o440\x00\x00\x00\x00\x00\x00\x00') + blocks(TEXT) +
                       tar_header('c.txt', size_field=b'4_4_0\x00\x00\x00\x00\x00\x00\x00') + blocks(TEXT) + END),
        'size_not_a_number': member('a.txt') + tar_header('b.txt', size_field=b'12x45\x00\x00\x00\x00\x00\x00\x00') + END,
        'size_empty': tar_header('a.txt', size_field=b'\x00' * 12) + member('b.txt') + END,
        'member_over_size_limit': tar_header('big.bin', 65 * MIB) + blocks(TEXT) + END,
        'members_205': b''.join(member(f'f{i:03d}.txt', b'line\r\n') for i in range(205)) + END,
        'gnu_long_name': long_name(b'long/' + b'n' * 300 + b'.txt') + member('short') + END,
        'gnu_long_folder': long_name(b'longdir/' + b'd' * 200 + b'//') + tar_header('x', 0, b'5') + member('ok.txt') + END,
        'gnu_long_link': long_name(b'target' * 30, b'K') + member('a.txt') + END,
        'gnu_long_then_end': long_name(b'n' * 200) + END,
        'gnu_long_then_junk': long_name(b'n' * 200) + b'J' * 512 + END,
        'pax_path': pax([('path', 'real/name.txt')]) + member('short') + member('next.txt', other) + END,
        'pax_path_slashes': pax([('path', 'real/name///')]) + member('short') + END,
        'pax_path_nul': member('first.txt') + pax([('path', b'bad\x00name')]) + member('short') + member('never.txt') + END,
        'pax_path_raw_bytes': pax([('path', b'raw\xff\xfe/n.txt')]) + member('short') + END,
        'pax_size_smaller': pax([('size', '10')]) + member('a.txt') + member('b.txt', other) + END,
        'pax_size_larger': pax([('size', str(len(TEXT) + 600))]) + member('a.txt') + member('b.txt', other) + END,
        'pax_size_not_a_number': pax([('size', 'abc')]) + member('a.txt') + member('b.txt', other) + END,
        'pax_size_negative': member('first.txt') + pax([('size', '-5')]) + member('a.txt') + END,
        'pax_global_path': pax([('path', 'same.txt')], b'g') + member('a.txt') + member('b.txt', other) + END,
        'pax_global_size': pax([('size', '7')], b'g') + member('a.txt') + member('b.txt', other) + END,
        'pax_record_bad_length': member('first.txt') + tar_header(b'p', 12, b'x') + blocks(b'99 path=a\n\x00\x00') + member('a.txt') + END,
        'pax_record_no_equals': member('first.txt') + tar_header(b'p', 8, b'x') + blocks(b'8 pathx\n') + member('a.txt') + END,
        'pax_overhead': pax([('comment', 'c' * 5000)]) + member('a.txt') + END,
        'pax_then_end': member('first.txt') + pax([('path', 'x')]) + END,
        'pax_then_pax': pax([('path', 'one')]) + pax([('path', 'two')]) + member('a.txt') + END,
        'pax_charset_binary': pax([('hdrcharset', 'BINARY'), ('path', b'bin\xff.txt')]) + member('a.txt') + END,
        'pax_solaris': pax([('path', 'sol.txt')], b'X') + member('a.txt') + END,
        'sparse_1_0': (pax([('GNU.sparse.major', '1'), ('GNU.sparse.minor', '0'), ('GNU.sparse.name', 'sparse10.bin'),
                            ('GNU.sparse.realsize', str(len(TEXT)))]) +
                       tar_header('x', 512 + len(TEXT)) + blocks(sparse_text) + blocks(TEXT) + member('after.txt') + END),
        'sparse_0_1': (pax([('GNU.sparse.map', '0,100,300,%d' % (len(TEXT) - 100)), ('GNU.sparse.size', '500'),
                            ('GNU.sparse.name', 'sparse01.bin')]) + member('x') + member('after.txt') + END),
        'sparse_0_0': (pax([('GNU.sparse.size', '400'), ('GNU.sparse.numblocks', '1'), ('GNU.sparse.offset', '100'),
                            ('GNU.sparse.numbytes', '200')]) + member('sparse00.bin') + member('after.txt') + END),
        'sparse_old_gnu': bytes(old_sparse) + blocks(TEXT) + member('after.txt') + END,
        'sparse_map_not_numbers': member('first.txt') + pax([('GNU.sparse.map', '1,x')]) + member('a.txt') + END,
        'sparse_size_not_a_number': member('first.txt') + pax([('GNU.sparse.size', 'zz')]) + member('a.txt') + END,
        'sparse_1_0_no_map': member('first.txt') + pax([('GNU.sparse.major', '1'), ('GNU.sparse.minor', '0')]) + member('a.txt', b'no newline here') + END,
        'tar_inside_tar': member('inner.tar', member('a.txt') + END) + member('inner.zip', zip_file([E('a.txt')])) + END,
    }
    return {'tar_' + key: value for key, value in bases.items()}


def gzip_with(data, flags=0, extra=b'', name=b'', comment=b'', crc=None, size=None):
    head = b'\x1f\x8b\x08' + bytes([flags]) + b'\x00\x00\x00\x00\x02\xff'
    if flags & 4:
        head += struct.pack('<H', len(extra)) + extra
    if flags & 8:
        head += name + b'\x00'
    if flags & 16:
        head += comment + b'\x00'
    if flags & 2:
        head += b'\x12\x34'
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return head + c.compress(data) + c.flush() + struct.pack(
        '<II', zlib.crc32(data) if crc is None else crc, (len(data) if size is None else size) & 0xFFFFFFFF)


def compressed_bases(rng):
    other = b'A second text, different from the first.\r\n' * 5
    small = member('a.txt') + member('dir/b.txt', other) + END
    big = member('first.txt') + member('random.bin', rng.randbytes(300 * 1024)) + member('last.txt', other) + END
    half = len(small) // 2 // 512 * 512
    gz, bz, xz = gzip.compress(small, mtime=0), bz2.compress(small), lzma.compress(small)
    big_gz, big_bz, big_xz = gzip.compress(big, mtime=0), bz2.compress(big), lzma.compress(big)
    spoiled = bytearray(big_gz)
    spoiled[len(spoiled) // 2] ^= 0x01
    bases = {
        'gz': gz, 'bz2': bz, 'xz': xz, 'lzma_alone': lzma.compress(small, format=lzma.FORMAT_ALONE),
        'gz_big': big_gz, 'bz2_big': big_bz, 'xz_big': big_xz,
        'gz_two_members': gzip.compress(small[:half], mtime=0) + gzip.compress(small[half:], mtime=0),
        'bz2_two_streams': bz2.compress(small[:half]) + bz2.compress(small[half:]),
        'xz_two_streams': lzma.compress(small[:half]) + lzma.compress(small[half:]),
        'gz_zero_bytes_behind': gz + b'\x00' * 700,
        'gz_zero_bytes_between': gzip.compress(small[:half], mtime=0) + b'\x00' * 9 + gzip.compress(small[half:], mtime=0),
        'gz_text_behind': gz + b'not a gzip member',
        'bz2_text_behind': bz + b'not a bzip2 stream',
        'xz_text_behind': xz + b'not an xz stream',
        'xz_zero_bytes_behind': xz + b'\x00' * 8,
        'xz_zero_bytes_behind_7': xz + b'\x00' * 7,
        'bz2_zero_bytes_behind': bz + b'\x00' * 8,
        'gz_header_fields': gzip_with(small, flags=4 | 8 | 16 | 2, extra=b'extra!', name=b'a.tar', comment=b'hello'),
        'gz_name_runs_to_end': b'\x1f\x8b\x08\x08\x00\x00\x00\x00\x02\xffname without end',
        'gz_crc_wrong': gzip_with(small, crc=1),
        'gz_size_wrong': gzip_with(small, size=5),
        'gz_two_bytes': b'\x1f\x8b',
        'gz_method_wrong': b'\x1f\x8b\x07' + gz[3:],
        'gz_of_empty_tar': gzip.compress(END, mtime=0),
        'gz_of_nothing': gzip.compress(b'', mtime=0),
        'gz_of_text': gzip.compress(TEXT * 30, mtime=0),
        'gz_of_zero_block_then_text': gzip.compress(b'\x00' * 512 + TEXT, mtime=0),
        'gz_data_behind_tar': gzip.compress(small + b'bytes after the end blocks', mtime=0),
        'gz_spoiled_middle': bytes(spoiled),
        'gz_stored_blocks': __import__('make_set_s').gzip_stored(small),
        'bz2_of_text': bz2.compress(TEXT * 30),
        'xz_of_text': lzma.compress(TEXT * 30),
        'gz_of_zip': gzip.compress(zip_file([E('a.txt')]), mtime=0),
    }
    for label, data in (('gz', gz), ('bz2', bz), ('xz', xz), ('gz_big', big_gz), ('bz2_big', big_bz), ('xz_big', big_xz)):
        for cut in (5, 12, len(data) // 3, len(data) // 2, len(data) - 9, len(data) - 4, len(data) - 1):
            bases[f'{label}_cut_at_{cut}'] = data[:cut]
    # After-error path: a member read makes the decoder fail, then the read of the next header
    # asks the same decoder again (bz2: ValueError from then on; gzip and xz: the error again).
    for label, data in (('gz_big', big_gz), ('bz2_big', big_bz), ('xz_big', big_xz)):
        for cut in (len(data) // 2, len(data) - 9):
            bases[f'{label}_cut_at_{cut}_then_zeros'] = data[:cut] + b'\x00' * 624
            bases[f'{label}_cut_at_{cut}_then_text'] = data[:cut] + TEXT * 3
    for cut in (128 * 1024, 128 * 1024 + 10, 2 * 128 * 1024 + 10):
        bases[f'gz_big_cut_at_{cut}'] = big_gz[:cut]
    return {'packed_' + key: value for key, value in bases.items()}


def other_bases(rng):
    return {
        'other_empty': b'', 'other_text': TEXT * 10, 'other_random': rng.randbytes(3000),
        'other_511_zero_bytes': b'\x00' * 511, 'other_pk_only': b'PK\x05\x06', 'other_end_record_only': zip_file([]),
        'other_21_bytes': b'PK\x05\x06' + b'\x00' * 17, 'other_tar_magic_only': b'ustar\x00' * 100,
    }


# ---- damage -------------------------------------------------------------------------------------

def damaged(rng, data):
    """One damaged copy of data, and what was done."""
    out = bytearray(data)
    size = len(out)
    kind = rng.randrange(12)
    if size == 0:
        return bytes(rng.randbytes(rng.randrange(1, 40))), 'random bytes'
    if kind == 0:
        at = rng.randrange(min(size, 600))
        out[at] ^= 1 << rng.randrange(8)
        return bytes(out), f'bit flip at {at}'
    if kind == 1:
        at = size - 1 - rng.randrange(min(size, 120))
        out[at] ^= 1 << rng.randrange(8)
        return bytes(out), f'bit flip at {at}'
    if kind == 2:
        at = rng.randrange(size)
        out[at] = rng.randrange(256)
        return bytes(out), f'byte set at {at}'
    if kind == 3:
        at = rng.randrange(size)
        value = rng.choice([b'\xff\xff\xff\xff', b'\x00\x00\x00\x00', b'\xff\xff\xff\x7f', b'\x00\x00\x00\x80', b'7777', b'\x80\x00'])
        out[at:at + len(value)] = value
        return bytes(out[:max(size, at + len(value))]), f'extreme value at {at}'
    if kind == 4:
        cut = rng.randrange(size)
        return bytes(out[:cut]), f'cut at {cut}'
    if kind == 5:
        cut = rng.randrange(size // 512 + 1) * 512
        return bytes(out[:cut]), f'cut at {cut}'
    if kind == 6:
        extra = rng.choice([b'\x00' * rng.randrange(1, 2000), rng.randbytes(rng.randrange(1, 600)), b'PK\x05\x06' + b'\x00' * 18])
        return bytes(out) + extra, f'{len(extra)} bytes added behind'
    if kind == 7:
        extra = rng.choice([b'\x00' * 512, rng.randbytes(rng.randrange(1, 600)), b'\x00' * rng.randrange(1, 30)])
        return extra + bytes(out), f'{len(extra)} bytes added in front'
    if kind == 8:
        at, length = rng.randrange(size), rng.randrange(1, 600)
        out[at:at + length] = b'\x00' * len(out[at:at + length])
        return bytes(out), f'zeroed {length} at {at}'
    if kind == 9:
        at, length = rng.randrange(size), rng.choice([512, 1024, rng.randrange(1, 300)])
        return bytes(out[:at] + out[at:at + length] + out[at:]), f'piece of {length} at {at} repeated'
    if kind == 10:
        at, length = rng.randrange(size), rng.choice([512, rng.randrange(1, 300)])
        return bytes(out[:at] + out[at + length:]), f'piece of {length} at {at} removed'
    at = rng.randrange(min(size, 600))
    out[at] = rng.choice([0x00, 0xFF, 0x80, 0x2F, 0x2E, 0x30, 0x37, 0x4C, 0x78, 0x67, 0x53])
    return bytes(out), f'special byte at {at}'


# ---- KD-1: the liblzma memory limit ----------------------------------------------------------------

def zip_lzma_dictionaries(data):
    """Every zip local header of method 14 found in data, as (name bytes, offset of the local
    header, offset of the member's 4-byte LZMA header, dictionary size or None). The dictionary
    is read as zipfile.LZMADecompressor reads it: properties of the length in bytes 2-3 of that
    header, decoded by lzma._decode_filter_properties (None when they cannot be decoded)."""
    found = []
    at = data.find(b'PK\x03\x04')
    while at >= 0:
        if at + 30 <= len(data) and struct.unpack_from('<H', data, at + 8)[0] == 14:
            name_length, extra_length = struct.unpack_from('<HH', data, at + 26)
            name = data[at + 30:at + 30 + name_length]
            start = at + 30 + name_length + extra_length
            dictionary = None
            if start + 4 <= len(data):
                psize = struct.unpack_from('<H', data, start + 2)[0]
                try:
                    dictionary = lzma._decode_filter_properties(lzma.FILTER_LZMA1, data[start + 4:start + 4 + psize])['dict_size']
                except (lzma.LZMAError, ValueError, KeyError):
                    dictionary = None
            found.append((name, at, start, dictionary))
        at = data.find(b'PK\x03\x04', at + 1)
    return found


MEMBER_FAILED = re.compile(rb'member extraction failed: (.*) \(([A-Za-z_]+)\)', re.S)
MEMBER_SKIPPED = re.compile(rb'(?:member over size limit: |unsafe member path: )(.*)', re.S)
REFERENCE_MAX_MEMBERS = 200  # dexmond_mie/core.py:52 MAX_ARCHIVE_MEMBERS; _extract_zip walks infolist()[:200]


def lzma_dictionary_at(data, header_at):
    """(offset of the 4-byte LZMA header, dictionary size) of the member whose local header is at
    header_at, read as ZipFile.open and zipfile.LZMADecompressor read them (name and extra
    lengths from the local header); (None, None) when that cannot be read."""
    if header_at < 0 or header_at + 30 > len(data) or data[header_at:header_at + 4] != b'PK\x03\x04':
        return None, None
    name_length, extra_length = struct.unpack_from('<HH', data, header_at + 26)
    start = header_at + 30 + name_length + extra_length
    if start + 4 > len(data):
        return start, None
    psize = struct.unpack_from('<H', data, start + 2)[0]
    try:
        return start, lzma._decode_filter_properties(lzma.FILTER_LZMA1, data[start + 4:start + 4 + psize])['dict_size']
    except (lzma.LZMAError, ValueError, KeyError):
        return start, None


def kd1_explains(data, want, have):
    """A sentence when the C++ view is EXACTLY the reference's view changed by KD-1, else None.

    KD-1: a zip lzma member whose dictionary is above the limit fails with "HardCeiling". The
    member order is the reference's: _extract_zip (dexmond_mie/core.py:656-684) walks
    zipfile's infolist()[:200]; this function opens the same bytes with zipfile to get it. For
    each C++ reason "member extraction failed: N (HardCeiling)":
      - N occurs once in that order, its method is 14, and its dictionary, read here from the
        local header at its header offset, is above the limit;
      - in the reference's view N was either failed with another error type (that reason's type
        becomes HardCeiling, same position), or extracted: its entry is removed and the reason is
        inserted at the position the reference's code gives it. That code appends, in this
        order, the coverage reasons and "more than 200 members" before the loop, then each
        member's reason at its turn; so the position is the number of reasons from before the
        loop plus those of members that come before N;
      - a reference reason "archive could not be read" (raised out of the loop) is not
        explained here.
    After that is_archive, members, reasons and complete must all be equal, and the C++ result
    must be not complete. Anything else: None (the difference fails)."""
    if not have or 'members' not in want or want.get('is_archive') != have.get('is_archive'):
        return None
    if have.get('complete') is not False:
        return None
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            infos = zf.infolist()[:REFERENCE_MAX_MEMBERS]
    except Exception:  # noqa: BLE001 - not openable: not explained
        return None
    order = [info.filename.encode('utf-8', 'surrogateescape') for info in infos]
    reasons = [bytes.fromhex(r) for r in want.get('reasons_hex', [])]
    members = list(want.get('members', []))

    def owner(reason):  # the member a reference reason belongs to; None = from before the loop
        match = MEMBER_FAILED.fullmatch(reason) or MEMBER_SKIPPED.fullmatch(reason)
        if match:
            return match.group(1)
        if reason == b'member/byte budget exhausted':
            return b'\x00budget'  # the loop stops there: after every member that was taken
        if reason.startswith(b'archive could not be read'):
            raise LookupError
        return None

    said = []
    have_reasons = [bytes.fromhex(r) for r in have.get('reasons_hex', [])]
    for reason in have_reasons:
        match = MEMBER_FAILED.fullmatch(reason)
        if not match or match.group(2) != b'HardCeiling':
            continue
        name = match.group(1)
        if order.count(name) != 1 or infos[order.index(name)].compress_type != 14:
            return None
        info = infos[order.index(name)]
        start, dictionary = lzma_dictionary_at(data, info.header_offset)
        if dictionary is None or dictionary <= LZMA_LIMIT:
            return None
        failed = [i for i, r in enumerate(reasons)
                  if (m := MEMBER_FAILED.fullmatch(r)) and m.group(1) == name and m.group(2) != b'HardCeiling']
        entries = [m for m in members if bytes.fromhex(m['name_hex']) == name]
        if len(failed) == 1 and not entries:
            said.append(f'{name!r}: the reference failed it too ({MEMBER_FAILED.fullmatch(reasons[failed[0]]).group(2).decode()})')
            reasons[failed[0]] = reason
        elif len(entries) == 1 and not failed:
            try:
                owners = [owner(r) for r in reasons]
            except LookupError:
                return None
            before = order[:order.index(name)]
            if any(o is not None and o != b'\x00budget' and order.count(o) != 1 for o in owners):
                return None  # a reason naming a member that is not in the order once: not placed
            position = sum(1 for o in owners if o is None or (o != b'\x00budget' and o in before))
            members.remove(entries[0])
            reasons.insert(position, reason)
            said.append(f'{name!r}: the reference extracted it; reason at position {position}')
        else:
            return None
        said[-1] += f', dictionary {dictionary} bytes (LZMA header at offset {start}) > limit {LZMA_LIMIT}'
    if not said:
        return None
    changed = {'is_archive': want['is_archive'], 'members': members, 'reasons_hex': [r.hex() for r in reasons],
               'complete': not reasons}
    if any(changed[field] != have.get(field) for field in FIELDS if field in want):
        return None
    return '; '.join(said)


KD4_EXPECT = {}  # label of a "KD-4 check" case: (form, the number text with the white space)


XZ_MAGIC = b'\xfd7zXZ\x00'


def lzma_alone_header_ok(dictionary, size):
    """The .lzma header check liblzma's auto decoder makes (it is picky there): a dictionary of 2^n
    or 2^n + 2^(n-1), or UINT32_MAX; an uncompressed size unknown (all ones) or below 2^38."""
    if size != 2 ** 64 - 1 and size >= 2 ** 38:
        return False
    if dictionary == 0xFFFFFFFF:
        return True
    d = dictionary - 1
    for shift in (2, 3, 4, 8, 16):
        d |= d >> shift
    d = (d + 1) & 0xFFFFFFFF
    return d == dictionary


def declared_dictionary(head):
    """The dictionary a .xz (first block's LZMA2 filter) or .lzma header at the start of `head`
    declares, read from its bytes; None when no header liblzma's auto decoder would accept."""
    if head.startswith(XZ_MAGIC):
        if len(head) < 14:
            return None
        start, at = 12, 14
        size = (head[start] + 1) * 4
        flags = head[start + 1]

        def varint(position):
            value, shift = 0, 0
            while position < start + size:
                byte = head[position]
                value |= (byte & 0x7F) << shift
                position += 1
                if not byte & 0x80:
                    return value, position
                shift += 7
            return None, position
        if flags & 0x40:
            _, at = varint(at)
        if flags & 0x80:
            _, at = varint(at)
        for _ in range((flags & 3) + 1):
            filter_id, at = varint(at)
            length, at = varint(at)
            if filter_id is None or length is None or at + length > len(head):
                return None
            if filter_id == 0x21 and length == 1:
                code = head[at]
                return 0xFFFFFFFF if code == 40 else (2 | (code & 1)) << (code // 2 + 11)
            at += length
        return None
    if head.startswith(b'LZIP'):  # the auto decoder's .lz branch: not read here, so never explained
        return None
    if len(head) < 13 or head[0] >= 225:
        return None
    dictionary, size = struct.unpack_from('<IQ', head, 1)
    return dictionary if lzma_alone_header_ok(dictionary, size) else None


CEILING_REASON = re.compile(r'\(HardCeiling(?::[^)]*)?\)|LZMA dictionary over the memory limit at offset \d+')
CEILING_OFFSET = re.compile(r'LZMA dictionary over the memory limit at offset (\d+)')


def is_ceiling_reason(reason):
    """A HardCeiling reason of the LZMA limit only (reviewer B-4546): any other hard limit (entries,
    produced bytes, header data) is not KD-1 and leaves a difference unexplained."""
    return 'LZMA dictionary over the memory limit' in reason and bool(CEILING_REASON.search(reason))


def alone_size_zero(head):
    """The P-Z shape (reviewer B-4590): a .lzma header the auto decoder accepts whose uncompressed
    size is exactly 0. Its dictionary is never used, so it is not over the limit."""
    if head.startswith(XZ_MAGIC) or head.startswith(b'LZIP') or len(head) < 13 or head[0] >= 225:
        return False
    pb, rest = divmod(head[0], 45)
    lp, lc = divmod(rest, 9)
    dictionary, size = struct.unpack_from('<IQ', head, 1)
    return lc + lp <= 4 and lzma_alone_header_ok(dictionary, size) and size == 0


def lzma_streams(data):
    """The .lzma/.xz streams of `data` in order, as LZMAFile reads them: [(offset, dictionary or
    None)]. LZMADecompressor (FORMAT_AUTO, NO memory limit) only finds where each stream ends; each
    dictionary is read from the header bytes at its offset (declared_dictionary). The walk stops at
    a stream whose dictionary is over the limit (not decoded here), at one that does not decode, or
    at the end of the data."""
    streams, position = [], 0
    while position < len(data):
        head = data[position:]
        dictionary = declared_dictionary(head)
        streams.append((position, dictionary))
        if dictionary is not None and dictionary > LZMA_LIMIT and not alone_size_zero(head):
            break
        decoder = lzma.LZMADecompressor(format=lzma.FORMAT_AUTO)
        try:
            decoder.decompress(head, max_length=1 << 20)
            while not decoder.eof and not decoder.needs_input:
                decoder.decompress(b'', max_length=1 << 20)
        except lzma.LZMAError:
            break
        if not decoder.eof:
            break
        position = len(data) - len(decoder.unused_data)
    return streams


def kd1_compressed_explains(data, want, have):
    """A sentence when the C++ view is EXACTLY KD-1 on the compressed-tar path, else None
    (reviewer B-4519 step (b), accepted with conditions in B-4545). All must hold:
      (1) the C++ view is the ceiling shape: an archive, not complete, every reason a HardCeiling
          one, its members a prefix of the reference's (none, or the first ones);
      (2) independently of both readers (lzma_streams), the file's streams, walked in order with no
          memory limit, reach one whose header bytes declare a dictionary over the limit;
      (4) that stream's offset is the offset the C++ reason names;
      (5) is_archive differs, if at all, only as reference false / C++ true.
    Every stream's offset and declared dictionary are printed in the sentence (6)."""
    if not have or have.get('is_archive') is not True or have.get('complete') is not False:
        return None
    if want.get('is_archive') not in (True, False):
        return None
    reasons = [bytes.fromhex(r).decode('utf-8', 'replace') for r in have.get('reasons_hex', [])]
    want_reasons = [bytes.fromhex(r).decode('utf-8', 'replace') for r in want.get('reasons_hex', [])]
    ceiling = [r for r in reasons if is_ceiling_reason(r)]
    other = [r for r in reasons if not is_ceiling_reason(r)]
    mine, theirs = have.get('members') or [], want.get('members') or []
    stopped = not other and mine == theirs[:len(mine)]
    # read as a plain tar after the xz/lzma attempt stopped (B-4590 (4)): the reference's members AND
    # reasons, plus exactly the ceiling reasons
    plain = other == want_reasons and mine == theirs and want.get('is_archive') is True
    if not ceiling or not (stopped or plain):
        return None
    named = {int(m.group(1)) for r in ceiling for m in CEILING_OFFSET.finditer(r)}
    if len(named) != 1:
        return None
    streams = lzma_streams(data)
    over = [(at, d) for at, d in streams if d is not None and d > LZMA_LIMIT and not alone_size_zero(data[at:])]
    if not over or over[0][0] != next(iter(named)):
        return None
    walk = ', '.join(f'{at}: {d if d is not None else "no header"}' for at, d in streams)
    return (f'stream at offset {over[0][0]} declares a dictionary of {over[0][1]} bytes > limit {LZMA_LIMIT}, '
            f'the offset the engine names (streams walked, offset: dictionary: {walk}); the engine: '
            + '; '.join(reasons) + ('' if stopped else ' (read as a plain tar after the stop)'))


def kd4_explains(label, want, have):
    """A sentence when the C++ view is exactly KD-4's (ARCHIVE_SPEC.md section 9: a number with
    white space beyond ASCII is refused; Python's int() takes it), else None. The engine raises
    ValueError where the reference reads the number, as int() does for an invalid literal:
      - "text" form (the pax header first): the archive cannot be opened, so the C++ view is
        not an archive, no members, the one reason "archive could not be read (ValueError:
        invalid literal for int() with base 10: <repr of the number text, cut to 200>)";
      - "type" form (behind a first member): that member only, and the one reason "tar header
        unreadable (ValueError)".
    The reference's view must differ from that (it reads the number)."""
    form, item = KD4_EXPECT[label]
    if not have or 'members' not in want:
        return None
    if form == 'text':
        reason = f'archive could not be read (ValueError: invalid literal for int() with base 10: {repr(item)[:200]})'
        expected = {'is_archive': False, 'members': [], 'complete': False}
    else:
        if not want['members'] or bytes.fromhex(want['members'][0]['name_hex']) != b'first.txt':
            return None
        reason = 'tar header unreadable (ValueError)'
        expected = {'is_archive': want['is_archive'], 'members': want['members'][:1], 'complete': False}
    expected['reasons_hex'] = [as_hex(reason)]
    if all(want.get(field) == expected[field] for field in FIELDS if field in want):
        return None  # the reference refuses it too: then this is not KD-4
    if any(have.get(field) != expected[field] for field in FIELDS if field in want):
        return None
    return f'{form} form: the engine refuses {item!r} (white space beyond ASCII), the reference reads it'


def lzma_member(dictionary, data=TEXT):
    """A zip lzma member (zipfile's 4-byte header and properties, then the stream) whose
    properties declare `dictionary` bytes; the stream itself is unchanged and decodes."""
    packed = pack_member(14, data)
    return packed[:5] + struct.pack('<I', dictionary) + packed[9:]


def fixed_cases():
    """(label, bytes, note): the KD-1 cases, behind all variants (see the module text)."""
    def mixed(dictionary):
        return zip_file([E('a', method=0), E('b', method=8), E('c', method=12),
                         E('d', method=14, packed=lzma_member(dictionary))])
    yield 'zip_lzma_dictionary_at_limit', zip_file([E('a.txt', method=14, packed=lzma_member(LZMA_LIMIT))]), 'fixed'
    yield 'zip_mixed_dictionary_at_limit', mixed(LZMA_LIMIT), 'fixed'
    # over the limit: 1 byte over and 1 GiB (not 4 GiB: the reference really asks liblzma for
    # the dictionary, and a machine without overcommit room would refuse that)
    yield 'zip_lzma_dictionary_over_limit', zip_file([E('a.txt', method=14, packed=lzma_member(LZMA_LIMIT + 1)),
                                                     E('b.txt', method=0)]), 'KD-1 check'
    yield 'zip_mixed_dictionary_over_limit', mixed(LZMA_LIMIT + 1), 'KD-1 check'
    yield 'zip_mixed_dictionary_1_gib', mixed(1024 * MIB), 'KD-1 check'
    # The text of int()'s ValueError in the coverage reason (night of 2026-11-25, seed 20261125:
    # bytes that are not UTF-8 shown as \udcXX, the repr cut at 200 characters). A str from a
    # pax value (GNU.sparse.map, GNU.sparse.size) and bytes (the GNU sparse 1.0 map).
    texts = {
        # (not U+0085, U+00A0 or other white space beyond ASCII: Python's int() takes those, the engine
        # refuses them, known difference KD-4)
        'not_utf8': b'1,3\x80\x00', 'c1_control': '1,3\u0080'.encode(), 'soft_hyphen': '1,3\u00ad'.encode(),
        'printable_latin': '1,\u00e99'.encode(), 'line_separator': '1,\u2028'.encode(),
        'tag_character': '1,\U000e0001'.encode(), 'emoji': '1,\U0001f600'.encode(), 'unassigned': '1,\u0378'.encode(),
        'single_quote': b"1,a'b", 'both_quotes': b'1,a\'b"c', 'backslash': b'1,a\\b\tc',
        'long_text': b'1,' + b'x' * 300, 'long_escapes': b'1,' + b'\x80' * 100, 'long_mixed': b'1,' + b'\xc3\xa9\x01' * 90,
        'digit_limit': b'1,' + b'7' * 4301, 'digit_limit_then_nul': b'1,' + b'7' * 4301 + b'\x00x',
        'at_digit_limit_then_nul': b'1,' + b'7' * 4300 + b'\x00x', 'digits_then_nul': b'1,12\x00',
        'str_space_1c': b'1,\x1c5,7,\x1f8', 'empty_item': b'1,,2', 'underscores': b'1,1__2',
    }
    # Each twice: the pax header first (tarfile.open raises, and the reason carries the whole text:
    # "archive could not be read (ValueError: ...)"), and behind a first member (the reason gives
    # the error type only, and the member before it must be extracted).
    def both(label, body):
        yield f'tar_int_text_{label}', body + member('a.txt') + END, 'fixed'
        yield f'tar_int_type_{label}', member('first.txt') + body + member('a.txt') + END, 'fixed'
    for label, value in texts.items():
        yield from both(f'map_{label}', pax([('GNU.sparse.map', value)]))
    # KD-4 (white space beyond ASCII in a number: Python's int() takes it, the engine refuses it):
    # each must differ from the reference in exactly that way (kd4_explains)
    for label, char in (('nel', '\u0085'), ('no_break_space', '\u00a0')):
        item = '3' + char
        body = pax([('GNU.sparse.map', ('1,' + item).encode('utf-8'))])
        KD4_EXPECT[f'tar_kd4_text_map_{label}'] = ('text', item)
        KD4_EXPECT[f'tar_kd4_type_map_{label}'] = ('type', item)
        yield f'tar_kd4_text_map_{label}', body + member('a.txt') + END, 'KD-4 check'
        yield f'tar_kd4_type_map_{label}', member('first.txt') + body + member('a.txt') + END, 'KD-4 check'
    yield from both('size_digit_limit', pax([('GNU.sparse.size', b'9' * 5000)]))
    yield from both('size_not_utf8', pax([('GNU.sparse.size', b'5\xff\xfe')]))
    sparse_10 = pax([('GNU.sparse.major', '1'), ('GNU.sparse.minor', '0'), ('GNU.sparse.name', 'sparse10.bin'),
                     ('GNU.sparse.realsize', str(len(TEXT)))])
    lines = {
        'first_long_nul': b'\x00' * 300 + b'\n', 'first_high_bytes': b'1\x80\xff\n', 'first_space_1c': b'\x1c1\n0\n5\n',
        'second_space_1f': b'1\n\x1f0\n5\n', 'second_quote': b"1\n0'\n5\n", 'second_long': b'1\n' + b'\xc3\xa9' * 400 + b'\n5\n',
    }
    for label, text in lines.items():
        body = sparse_10 + tar_header('x', 512 + len(TEXT)) + blocks(text) + blocks(TEXT)
        yield f'tar_int_text_sparse_1_0_{label}', body + END, 'fixed'
        yield f'tar_int_type_sparse_1_0_{label}', member('first.txt') + body + END, 'fixed'
    # Night of 2026-11-29, seed 20261129, input 125173 (reviewer B-4522): a GNU sparse 0.0 value that
    # int() refuses raises AFTER the reader has read the next header, so open() finds no first member
    # without an error, and the reference's own tf.next() reads on. Compared with the reference.
    def sparse_00(offset='100', numbytes='200'):
        return pax([('GNU.sparse.size', '400'), ('GNU.sparse.numblocks', '1'), ('GNU.sparse.offset', offset),
                     ('GNU.sparse.numbytes', numbytes)])
    yield 'tar_sparse_0_0_bad_offset_first', sparse_00(offset='/00') + member('sparse00.bin') + member('after.txt') + END, 'fixed'
    yield 'tar_sparse_0_0_bad_offset_second', (member('first.txt') + sparse_00(offset='/00') + member('sparse00.bin') +
                                               member('after.txt') + END), 'fixed'
    yield 'tar_sparse_0_0_bad_numbytes_first', sparse_00(numbytes='2x0') + member('sparse00.bin') + member('after.txt') + END, 'fixed'
    yield 'tar_leading_zero_block_then_member', b'\x00' * 512 + member('a.txt') + END, 'fixed'
    # Input 177714 (B-4519, B-4545): a .lzma/.xz tar is read up to a dictionary of exactly 256 MiB
    # (compared field by field), and one over the limit is "not fully scanned" with the HardCeiling
    # reason naming the stopped stream's offset: KD-1 checks, which must differ from the reference in
    # exactly the KD-1 way (kd1_compressed_explains) and fail if equal.
    inner = member('a.txt') + END
    yield 'tar_lzma_alone_dictionary_256_mib', lzma_alone_with_dictionary(inner, LZMA_LIMIT), 'fixed'
    yield 'tar_xz_dictionary_256_mib', xz_with_dictionary_code(inner, 32), 'fixed'
    yield 'tar_xz_bcj_x86_dictionary_256_mib', xz_with_dictionary_code(inner, 32, bcj_x86=True), 'fixed'
    # 256 MiB + 1 is not a dictionary the .lzma header check accepts: both sides refuse the header
    yield 'tar_lzma_alone_dictionary_256_mib_plus_1', lzma_alone_with_dictionary(inner, LZMA_LIMIT + 1), 'fixed'
    for label, dictionary in (('384_mib', LZMA_LIMIT + LZMA_LIMIT // 2), ('2_gib', 2048 * MIB),
                              ('uint32_max', 0xFFFFFFFF)):
        yield f'tar_lzma_alone_dictionary_{label}', lzma_alone_with_dictionary(inner, dictionary), 'KD-1 check'
    for label, code in (('384_mib', 33), ('uint32_max', 40)):
        yield f'tar_xz_dictionary_{label}', xz_with_dictionary_code(inner, code), 'KD-1 check'
    # Multi-stream: a two-stream .xz tar whose SECOND stream declares 384 MiB (B-4526), and a .lzma
    # chain of empty streams whose fourth declares 2 GiB (the shape of default variant 02304, B-4545).
    first_stream = lzma.compress(member('a.txt'), format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32)
    yield ('tar_xz_second_stream_over_limit', first_stream + xz_with_dictionary_code(member('b.txt') + END, 33),
           'KD-1 check')
    empty_alone = lzma.compress(b'', format=lzma.FORMAT_ALONE)
    yield ('lzma_alone_empty_chain_fourth_over_limit',
           empty_alone * 3 + lzma_alone_with_dictionary(b'', 2048 * MIB) + empty_alone, 'KD-1 check')
    # P-Z (B-4590): a size-0 .lzma header declaring a dictionary over the limit is an empty stream;
    # compared field by field with the reference, both views printed ('fixed printed').
    def size_zero_header(dictionary, range_first=0):
        return b'\x5d' + struct.pack('<IQ', dictionary, 0) + bytes([range_first]) + b'\x00' * 4
    yield 'zero_chain_511_byte_130_0x80', b'\x00' * 130 + b'\x80' + b'\x00' * 380, 'fixed printed'  # 02304's bytes
    zero_tar = bytearray(b'\x00' * 1024)
    zero_tar[18 * 30 + 4] = 0x80
    yield 'tar_zero_blocks_chain_header_2_gib', bytes(zero_tar), 'fixed printed'
    yield 'lzma_size_zero_2_gib_then_stream', size_zero_header(2048 * MIB) + lzma.compress(inner, format=lzma.FORMAT_ALONE), 'fixed printed'
    yield 'lzma_size_zero_2_gib_then_garbage', size_zero_header(2048 * MIB) + b'garbage that is no stream', 'fixed printed'
    yield 'lzma_size_zero_2_gib_then_tar', size_zero_header(2048 * MIB) + inner, 'fixed printed'
    yield 'lzma_size_zero_uint32_max_bad_range_coder', size_zero_header(0xFFFFFFFF, range_first=1), 'fixed printed'
    yield 'lzma_size_zero_not_picky_dictionary', size_zero_header(LZMA_LIMIT + 1), 'fixed printed'
    # A PLAIN tar whose first 13 bytes (its first member's name) form an LZMA_Alone header with a
    # 2 GiB dictionary and an unknown size (B-4525): the reference decodes garbage, gets an error,
    # and opens it plain; the engine stops at the ceiling and must still open it plain. Same members
    # on both sides, and the HardCeiling reason in the engine's view only.
    lzma_like = b']' + struct.pack('<I', 2048 * MIB) + b'\xff' * 8
    yield 'tar_plain_named_like_lzma_alone', member(lzma_like, TEXT) + member('a.txt') + END, 'ceiling plain check'


def lzma_alone_with_dictionary(data, dictionary):
    """data as a .lzma (LZMA_Alone) stream whose header declares `dictionary` (bytes 1-4); the
    stream itself was made with a small dictionary, which a larger declared one still decodes."""
    out = bytearray(lzma.compress(data, format=lzma.FORMAT_ALONE))
    struct.pack_into('<I', out, 1, dictionary)
    return bytes(out)


def xz_with_dictionary_code(data, code, bcj_x86=False):
    """data as a .xz stream whose first block's LZMA2 filter declares dictionary code `code`
    (40 = UINT32_MAX, else (2 | code & 1) << (code // 2 + 11)), behind a BCJ x86 filter if
    `bcj_x86`; made with a small dictionary, then the code patched and the block header's CRC32
    redone."""
    filters = ([{'id': lzma.FILTER_X86}] if bcj_x86 else []) + [{'id': lzma.FILTER_LZMA2, 'preset': 1}]
    out = bytearray(lzma.compress(data, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32, filters=filters))
    start = 12                                   # after the stream header
    size = (out[start] + 1) * 4
    flags = out[start + 1]
    at = start + 2

    def varint(position):
        value, shift = 0, 0
        while True:
            value |= (out[position] & 0x7F) << shift
            if not out[position] & 0x80:
                return value, position + 1
            position, shift = position + 1, shift + 7
    if flags & 0x40:
        _, at = varint(at)                       # compressed size
    if flags & 0x80:
        _, at = varint(at)                       # uncompressed size
    for _ in range((flags & 3) + 1):
        filter_id, at = varint(at)
        length, at = varint(at)
        if filter_id == 0x21 and length == 1:
            out[at] = code
            struct.pack_into('<I', out, start + size - 4, zlib.crc32(bytes(out[start:start + size - 4])))
            return bytes(out)
        at += length
    raise ValueError('no LZMA2 filter in the xz block header')


def ceiling_explains(want, have, mode='stopped'):
    """A sentence when a ceiling check passes (B-4519, B-4525), else None.
    A reference that failed (MemoryError) never passes. Equal views pass. Otherwise, when `plain`
    is false, the C++ view must be exactly an archive that was not read because of the hard
    ceiling: not complete, no members, every reason (HardCeiling). When `plain` is true (a plain
    tar opened after the xz/lzma attempt stopped), it must equal the reference in is_archive and
    members, and its reasons must be the reference's plus HardCeiling ones, not complete. When
    `mode` is 'later' (a later stream over the limit), the engine's members must be the first of the
    reference's (at least one, fewer than all), not complete, with a HardCeiling reason."""
    plain = mode == 'plain'
    if not have:
        return None
    want_reasons = [bytes.fromhex(r).decode('utf-8', 'replace') for r in want.get('reasons_hex', [])]
    if any('MemoryError' in r for r in want_reasons):
        return None
    reasons = [bytes.fromhex(r).decode('utf-8', 'replace') for r in have.get('reasons_hex', [])]
    ceiling = [r for r in reasons if is_ceiling_reason(r)]
    if mode == 'later':
        mine, theirs = have.get('members') or [], want.get('members') or []
        if (ceiling and have.get('complete') is False and have.get('is_archive') is True and mine
                and mine == theirs[:len(mine)] and len(mine) < len(theirs)):
            return f"the first {len(mine)} of the reference's {len(theirs)} members, then " + '; '.join(ceiling)
        return None
    if not plain and all(want.get(f) == have.get(f) for f in FIELDS if f in want):
        return 'both sides the same'
    if plain:
        if (ceiling and have.get('complete') is False and have.get('is_archive') == want.get('is_archive')
                and have.get('members') == want.get('members')
                and [r for r in reasons if not is_ceiling_reason(r)] == want_reasons):
            return 'the same members as the reference, plus ' + '; '.join(ceiling)
        return None
    if (have.get('is_archive') is True and have.get('complete') is False and not have.get('members')
            and reasons and len(ceiling) == len(reasons)):
        return 'the C++ engine stopped at the hard ceiling: an archive, not complete, ' + '; '.join(reasons)
    return None


# ---- the two sides ------------------------------------------------------------------------------

def build_engine(work):
    from dexmond_mie.core import Engine
    rules_copy = os.path.join(work, 'rules')
    shutil.copytree(os.path.join(REPO, 'rules'), rules_copy)
    rep_copy = os.path.join(work, 'reputation.json')
    shutil.copy(os.path.join(REPO, 'data', 'reputation.json'), rep_copy)
    return Engine(rules_dir=rules_copy, reputation_db=rep_copy, use_reputation=False, auto_evolution=False)


def as_hex(text):
    return text.encode('utf-8', 'surrogateescape').hex()


def reference_view(engine, core, path, temp_parent):
    """What the reference says about one file, in the probe's format."""
    view = {'is_archive': bool(engine._is_archive(path))}
    if not LINUX:
        return view
    tmpdir = tempfile.mkdtemp(prefix='dexmond_arc_', dir=temp_parent)
    try:
        budget = {'members': core.MAX_ARCHIVE_MEMBERS, 'bytes': core.MAX_ARCHIVE_TOTAL_BYTES}
        members, coverage = engine._extract_safely(path, tmpdir, budget)
        real = os.path.realpath(tmpdir)
        listed = []
        for name, member_path in members:
            with open(member_path, 'rb') as f:
                data = f.read()
            listed.append({'name_hex': as_hex(name), 'path_hex': os.fsencode(os.path.relpath(member_path, real)).hex(),
                           'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
        view.update({'members': listed, 'reasons_hex': [as_hex(r) for r in coverage['reasons']],
                     'complete': not coverage['reasons']})
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    return view


def run_probe(case_dir, temp_dir_length):
    """{file name: record}, the number of unreadable lines, the exit code. Lines are split on
    line feeds only (never str.splitlines)."""
    done = subprocess.run([PROBE, case_dir, '--temp-dir-length', str(temp_dir_length)], capture_output=True, timeout=3000)
    records, unreadable = {}, 0
    for line in done.stdout.split(b'\n'):
        if not line.strip():
            continue
        try:
            record = json.loads(line.decode('ascii'))
            records[record['file']] = record
        except (ValueError, KeyError):
            unreadable += 1
    return records, unreadable, done.returncode


def show(view):
    if view is None:
        return 'no line'
    text = {'is_archive': view.get('is_archive'), 'complete': view.get('complete')}
    text['reasons'] = [bytes.fromhex(r).decode('utf-8', 'backslashreplace') for r in view.get('reasons_hex', [])]
    text['members'] = [(bytes.fromhex(m['name_hex']).decode('utf-8', 'backslashreplace'),
                        bytes.fromhex(m['path_hex']).decode('utf-8', 'backslashreplace'), m['size'], m['sha256'][:12])
                       for m in view.get('members', [])]
    return json.dumps(text, ensure_ascii=True)


def all_cases(rng):
    """Yields (name, bytes, note): set S, the bases, then the damaged variants."""
    import make_set_s
    bases = []
    for name, data, _ in make_set_s.build_files(random.Random(make_set_s.SEED), False):
        if isinstance(data, bytes):
            bases.append(('setS_' + name, data))
    for group in (zip_bases(), tar_bases(), compressed_bases(rng), other_bases(rng)):
        bases.extend(sorted(group.items()))
    # Where the LZMA properties lie in each base (the dictionary size is at that header + 5 to + 8),
    # with the base's SHA-256: a damaged variant's offset can be placed even on a machine whose
    # compression libraries make other bytes.
    for label, data in bases:
        for member, header_at, start, dictionary in zip_lzma_dictionaries(data):
            print(f'base {label}: sha256 {hashlib.sha256(data).hexdigest()}, lzma member {member!r} local header at '
                  f'{header_at}, LZMA header at {start} (dictionary bytes {start + 5}-{start + 8}), dictionary {dictionary}')
    index = 0
    for label, data in bases:
        yield f'{index:05d}_{label[:60]}.bin', data, 'base'
        index += 1
    per_base = max(1, -(-MIN_VARIANTS // len(bases)))
    print(f'seed {SEED}; {len(bases)} base files; {per_base} damaged variants of each = {per_base * len(bases)} variants')
    for label, data in bases:
        if len(data) > 8 * MIB:
            continue
        for _ in range(per_base):
            changed, what = damaged(rng, data)
            yield f'{index:05d}_{label[:40]}_v.bin', changed, f'{label}: {what}'
            index += 1
    for label, data, note in fixed_cases():  # last: the variants above keep their numbers
        yield f'{index:05d}_{label[:60]}.bin', data, note
        index += 1


def main():
    rng = random.Random(SEED)
    counts = {field: [0, 0] for field in FIELDS}
    tally = {'inputs': 0, 'archive for the reference': 0, 'archive for C++': 0, 'inputs with a difference': 0,
             'no line from the probe': 0, 'unreadable lines': 0, 'probe failures': 0, 'damaged variants': 0,
             'known KD-1, not failing (listed)': 0, 'KD-1 checks': 0, 'KD-4 checks': 0, 'ceiling checks': 0,
             'inputs kept': 0}
    stopped = False
    shown = 0
    keeper = parity_keep.Keeper('archive_parity', KEEP_DIR, SEED)
    linux_table, out_file = None, None
    if REFERENCE_IN:
        linux_table = {}
        with open(REFERENCE_IN, 'rb') as f:
            for raw in f.read().split(b'\n'):
                if raw.strip():
                    record = json.loads(raw)
                    if 'header' in record:
                        linux_header = record['header']
                    else:
                        linux_table[record['file']] = record
        tally['inputs whose bytes differ between the systems (not compared)'] = 0
        print(f'reference answers from Linux: {len(linux_table)} inputs, {json.dumps(linux_header, sort_keys=True)}; '
              f'this Python: {sys.version.split()[0]}')
    with tempfile.TemporaryDirectory(prefix='mie-arc-') as work:
        engine, core = None, None
        if linux_table is None:
            engine = build_engine(work)
            from dexmond_mie import core
        case_dir, temp_parent = os.path.join(work, 'cases'), os.path.join(work, 't')
        os.mkdir(case_dir)
        os.mkdir(temp_parent)
        sample = tempfile.mkdtemp(prefix='dexmond_arc_', dir=temp_parent)
        temp_dir_length = len(os.fsencode(os.path.realpath(sample)))
        os.rmdir(sample)
        if linux_table is not None:
            temp_dir_length = linux_header['temp_dir_length']
        if REFERENCE_OUT and LINUX:
            out_file = open(REFERENCE_OUT, 'w', encoding='ascii', newline='\n')
            out_file.write(json.dumps({'header': {'temp_dir_length': temp_dir_length, 'python': sys.version.split()[0],
                                                  'seed': SEED}}) + '\n')
        if not LINUX and linux_table is None:
            print('not Linux: only is_archive is compared (the path rules are defined on Linux)')

        def compare(batch):
            nonlocal shown
            got, unreadable, code = ({}, 0, 0) if REFERENCE_ONLY else run_probe(case_dir, temp_dir_length)
            tally['unreadable lines'] += unreadable
            if code != 0:
                tally['probe failures'] += 1
                print(f'FAIL  the probe ended with exit code {code} on the batch starting at {batch[0][0]}')
            # every input of a batch the probe failed on, or with unreadable lines, is listed and
            # kept: one of them may be what broke the probe (r-01, B-4454 K-1)
            batch_problem = parity_keep.batch_problem(code, unreadable)
            for name, note, digest in batch:
                path = os.path.join(case_dir, name)
                if linux_table is not None:
                    entry = linux_table.get(name)
                    if entry is None or entry['input_sha256'] != digest:
                        tally['inputs whose bytes differ between the systems (not compared)'] += 1
                        if batch_problem:
                            with open(path, 'rb') as f:
                                keeper.keep(name, f.read(), note, why=batch_problem)
                        os.remove(path)
                        continue
                    want = entry['view']
                else:
                    want = reference_view(engine, core, path, temp_parent)
                if out_file is not None:
                    out_file.write(json.dumps({'file': name, 'input_sha256': digest, 'view': want}) + '\n')
                have = want if REFERENCE_ONLY else got.get(name)
                tally['inputs'] += 1
                tally['damaged variants'] += 0 if note in ('base', 'fixed', 'fixed printed', 'KD-1 check', 'KD-4 check', 'ceiling check',
                                                          'ceiling plain check', 'ceiling later check') else 1
                tally['archive for the reference'] += 1 if want['is_archive'] else 0
                tally['archive for C++'] += 1 if have and have.get('is_archive') else 0
                if have is None:
                    tally['no line from the probe'] += 1
                if note == 'fixed printed':  # P-Z strict cases: both views, whatever the outcome
                    print(f'STRICT CASE {name}\n      reference: {show(want)}\n      C++:       {show(have)}')
                kd1_check = (note in ('KD-1 check', 'KD-4 check', 'ceiling check', 'ceiling plain check', 'ceiling later check')
                             and 'members' in want
                             and not REFERENCE_ONLY)
                different = have is None
                for field in FIELDS:
                    if field not in want or kd1_check:
                        continue
                    counts[field][0] += 1
                    if have is None or want[field] != have.get(field):
                        counts[field][1] += 1
                        different = True
                if kd1_check:
                    # must differ from the reference in exactly the documented way (and so must
                    # differ); not in the field counts above
                    kd = note.split()[0]
                    if kd == 'KD-1':
                        with open(path, 'rb') as f:
                            data = f.read()
                        explained = kd1_explains(data, want, have) or kd1_compressed_explains(data, want, have)
                    elif kd == 'ceiling':
                        # B-4519: both views are printed, whatever the outcome
                        print(f'CEILING CASE {name}\n      reference: {show(want)}\n      C++:       {show(have)}')
                        explained = ceiling_explains(want, have, {'ceiling plain check': 'plain', 'ceiling later check': 'later'}.get(note, 'stopped'))
                    else:
                        explained = kd4_explains(name.split('_', 1)[1][:-4], want, have)  # '<number>_<label>.bin'
                    tally[f'{kd} checks'] += 1
                    if explained:
                        print(f'{kd} CHECK ok    {name}: {explained}')
                        different = False
                    else:
                        print(f'{kd} CHECK FAIL  {name}: the C++ view is not the reference view changed by {kd}\n'
                              f'      reference: {show(want)}\n      C++:       {show(have)}')
                        different = True
                if different:
                    with open(path, 'rb') as f:
                        data = f.read()
                    # fixed cases are compared strictly and never explained (reviewer B-4591 T1)
                    explained = None if kd1_check or note in ('fixed', 'fixed printed') else (
                        kd1_explains(data, want, have) or kd1_compressed_explains(data, want, have))
                    if explained:
                        # r-01's ruling of 2026-11-29: proven exactly by kd1_explains, listed every
                        # time with the input's SHA-256 and the dictionary size, not failing
                        tally['known KD-1, not failing (listed)'] += 1
                        print(f'KNOWN KD-1  {name} ({note}) sha256 {digest}: {explained}')
                    else:
                        tally['inputs with a difference'] += 1
                    if shown < 20 and not explained:
                        shown += 1
                        print(f'DIFF  {name} ({note}) sha256 {digest}\n      reference: {show(want)}\n      C++:       {show(have)}')
                        for member, header_at, start, dictionary in zip_lzma_dictionaries(data):
                            print(f'      lzma member {member!r}: local header at {header_at}, LZMA header at {start}, '
                                  f'dictionary {dictionary} bytes')
                    keeper.keep(name, data, note, why=parity_keep.why('known KD-1' if explained else 'difference', batch_problem),
                                kd1=explained)
                elif batch_problem:
                    with open(path, 'rb') as f:
                        keeper.keep(name, f.read(), note, why=batch_problem)
                tally['inputs kept'] = keeper.kept
                os.remove(path)
            gc.collect()

        batch = []
        for name, data, note in all_cases(rng):
            with open(os.path.join(case_dir, name), 'wb') as f:
                f.write(data)
            batch.append((name, note, hashlib.sha256(data).hexdigest()))
            if len(batch) >= BATCH_FILES:
                compare(batch)
                batch = []
                if deadline_passed():
                    stopped = True
                    break
        if batch and not stopped:
            compare(batch)

    if out_file is not None:
        out_file.close()
    if REFERENCE_ONLY:
        print(f"reference only: answers of {tally['inputs']} inputs written to {REFERENCE_OUT}")
        return 0 if tally['inputs'] and REFERENCE_OUT else 1
    for field in FIELDS:
        print(f'{field}: compared {counts[field][0]}, different {counts[field][1]}')
    for key, value in tally.items():
        print(f'{key}: {value}')
    keeper.summary()
    failed = (tally['inputs with a difference'] or tally['unreadable lines'] or tally['probe failures'] or
              (tally['inputs'] == 0 and not stopped))
    if stopped:
        print(f"archive_parity: STOPPED AT THE DEADLINE ({deadline_text()}) after {tally['damaged variants']} "
              f"damaged variants")
    print(f"archive_parity: compared {tally['damaged variants']} damaged variants")
    print(f"archive_parity: {tally['inputs with a difference']} differences")
    print(f"archive_parity: {tally['known KD-1, not failing (listed)']} known KD-1 differences (listed above, not failing)")
    print('archive_parity: FAIL' if failed else 'archive_parity: ok')
    if failed:
        return 1
    return 3 if stopped else 0


if __name__ == '__main__':
    raise SystemExit(main())
