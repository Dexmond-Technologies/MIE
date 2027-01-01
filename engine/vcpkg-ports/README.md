# engine/vcpkg-ports: build recipes of our own

Only for libraries whose version must differ from the one in the pinned vcpkg commit.

## yara (4.6.0)

YARA 4.6.0 fixes CVE-2026-142639 (stack exhaustion in compiling rule text). The owner chose to
move to it before releasing v1.1.1 (2026-12-14), instead of shipping 4.5.1 with the advisory
accepted. The vcpkg commit that MIE pins (9eec002df1cd109f8f104cd966a763daf9751489) carries
YARA 4.5.8, so this folder holds a copy of vcpkg's own recipe for YARA from that commit (files
`CMakeLists.txt`, `Disable-module-elf.patch`, `portfile.cmake`, `vcpkg.json`; vcpkg is
MIT-licensed) with two changes: the version (4.6.0) and the SHA-512 of the 4.6.0 source archive.

The reviewer's condition M-5, restated on 2026-12-14: the Python reference and the rules engine
use the same YARA library, built from the same source archive and this patch. No yara-python
4.6.0 exists, so CI builds the reference's binding (yara-python 4.5.4, pinned) against a shared
libyara 4.6.0 made from this recipe (the one declared difference: a shared build), and checks
that both sides report YARA 4.6.0.

The recipe leaves the `elf` module out (as vcpkg's does). The reference's rules use no
module at all (only strings, `uint16(0)` and `filesize`), so this does not change a match;
`engine/tests/rules_parity.py` compares the matches with yara-python on every push.

Used by: `-DVCPKG_OVERLAY_PORTS=<repo>/engine/vcpkg-ports` together with the manifest
feature `rules`.

A newer YARA is NOT taken silently, even for a security fix: a change of version or a fix is a recorded
patch here and goes to the reviewer first, because it can touch parity.
