#!/usr/bin/env python3
"""Harmless synthetic samples for P2-1 (reviewer's condition on option P2; design D-5): one file per
container format MIE does not open, plus controls it does open. Made here from fixed bytes; nothing is
downloaded and nothing inside is executable.

make_samples(folder) writes the files and returns {file name: expected format or None}. None means
"opened, so no container_not_unpacked finding" (a plain zip, a tar.gz). The encrypted zip's expected
value is "encrypted zip member"; its member is flagged encrypted (general-purpose bit 0) in both
headers, the bytes themselves are plain.
"""
from __future__ import annotations

import bz2
import gzip
import io
import lzma
import os
import struct
import tarfile
import zipfile

FILLER = b"A harmless test file made by MIE's tests. " * 8


def encrypted_flag_zip() -> bytes:
    """A stored zip of one member whose general-purpose flag has bit 0 set (local and central)."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as z:
        z.writestr("secret.txt", FILLER)
    data = bytearray(buffer.getvalue())
    local = data.find(b"PK\x03\x04")
    central = data.find(b"PK\x01\x02")
    assert local >= 0 and central >= 0
    struct.pack_into("<H", data, local + 6, struct.unpack_from("<H", data, local + 6)[0] | 1)
    struct.pack_into("<H", data, central + 8, struct.unpack_from("<H", data, central + 8)[0] | 1)
    return bytes(data)


def plain_zip() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("plain.txt", FILLER)
    return buffer.getvalue()


def zip_holding(name: str, data: bytes) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as z:
        z.writestr(name, data)
    return buffer.getvalue()


def tar_gz() -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as t:
        info = tarfile.TarInfo("plain.txt")
        info.size = len(FILLER)
        t.addfile(info, io.BytesIO(FILLER))
    return buffer.getvalue()


def iso_image() -> bytes:
    """An ISO 9660 primary volume descriptor at sector 16: type 1, "CD001", version 1."""
    data = bytearray(0x8800)
    data[0x8000:0x8007] = b"\x01CD001\x01"
    return bytes(data)


SAMPLES = {
    "sample.7z": (b"7z\xbc\xaf\x27\x1c\x00\x04" + FILLER, "7z"),
    "sample4.rar": (b"Rar!\x1a\x07\x00" + FILLER, "rar"),
    "sample5.rar": (b"Rar!\x1a\x07\x01\x00" + FILLER, "rar"),
    "sample.cab": (b"MSCF\x00\x00\x00\x00" + FILLER, "cab"),
    "sample.iso": (None, "iso"),
    "sample.gz": (None, "gzip"),
    "sample.bz2": (None, "bzip2"),
    "sample.xz": (None, "xz"),
    "sample.zst": (b"\x28\xb5\x2f\xfd" + FILLER, "zstd"),
    "encrypted.zip": (None, "encrypted zip member"),
    "holds-7z.zip": (None, "7z"),  # a zip whose member is a 7z: the zip is not fully scanned either
    # not fully scanned AND a real finding (the powershell indicator): never_clean replaces only CLEAN
    "suspicious.7z": (b"7z\xbc\xaf\x27\x1c\x00\x04 run: powershell -enc SQBFAFgA " + FILLER, "7z"),
    "plain.zip": (None, None),
    "plain.tar.gz": (None, None),
}


def make_samples(folder: str) -> dict:
    os.makedirs(folder, exist_ok=True)
    built = {
        "sample.iso": iso_image(),
        "sample.gz": gzip.compress(FILLER),
        "sample.bz2": bz2.compress(FILLER),
        "sample.xz": lzma.compress(FILLER, format=lzma.FORMAT_XZ),
        "encrypted.zip": encrypted_flag_zip(),
        "holds-7z.zip": zip_holding("inner.7z", SAMPLES["sample.7z"][0]),
        "plain.zip": plain_zip(),
        "plain.tar.gz": tar_gz(),
    }
    expected = {}
    for name, (data, kind) in SAMPLES.items():
        with open(os.path.join(folder, name), "wb") as f:
            f.write(data if data is not None else built[name])
        expected[name] = kind
    return expected


NOT_FULLY_SCANNED = "NOT FULLY SCANNED"
KEEPS_ITS_VERDICT = {"suspicious.7z": "SUSPICIOUS"}  # a not-fully-scanned file with a real finding


def check_results(expected: dict, results: dict, never_clean: bool = False) -> list[str]:
    """`results`: file name -> {"categories": [...], "state": ..., "descriptions": [...], "verdict": ...}.
    With `never_clean` (the stage 1 profile from the never_clean step on): an unopened container's
    verdict is "NOT FULLY SCANNED" (never CLEAN), unless it has a real finding, which keeps its own
    verdict; an opened control never carries that verdict. Returns the problems."""
    problems = []
    for name, kind in expected.items():
        got = results.get(name)
        if got is None:
            problems.append(f"{name}: no result")
            continue
        has = "container_not_unpacked" in got["categories"]
        verdict = str(got.get("verdict") or "")
        if kind is None:
            if has:
                problems.append(f"{name}: opened format got container_not_unpacked")
            if never_clean and verdict == NOT_FULLY_SCANNED:
                problems.append(f"{name}: an opened, fully scanned file shows {verdict!r}")
            continue
        if never_clean:
            want = KEEPS_ITS_VERDICT.get(name)
            if want is not None and not verdict.startswith(want):
                problems.append(f"{name}: verdict {verdict!r}, expected its own {want!r} verdict kept")
            if want is None and verdict != NOT_FULLY_SCANNED:
                problems.append(f"{name}: verdict {verdict!r}, expected {NOT_FULLY_SCANNED!r} (never CLEAN)")
        names_it = any(kind.split()[0] in d for d in got.get("descriptions", []))
        if not has or not names_it:
            problems.append(f"{name}: no container_not_unpacked finding naming {kind!r} ({got})")
        if got["state"] != "not_fully_scanned":
            problems.append(f"{name}: state {got['state']!r}, expected not_fully_scanned")
    return problems
