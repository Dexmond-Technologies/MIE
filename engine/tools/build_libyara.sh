#!/usr/bin/env bash
# Builds libyara from the source that engine/third_party/pins.json pins (the same archive, the same
# Disable-module-elf.patch and the same CMakeLists.txt as the vcpkg overlay port in engine/vcpkg-ports/yara),
# for the two uses outside the shipped programs. Linux only.
#
#   engine/tools/build_libyara.sh shared WORK PREFIX   the parity reference: a shared libyara for yara-python
#   engine/tools/build_libyara.sh fuzz   WORK PREFIX   fuzz_rules_scan: a static libyara instrumented like
#                                                      MIE's own fuzzed code (clang, ASan, UBSan, libFuzzer
#                                                      coverage)
#
# How each build differs from the shipped one (vcpkg: static, the default compiler, Release):
#   shared: BUILD_SHARED_LIBS=ON. Nothing else.
#   fuzz:   clang; -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined,fuzzer-no-link
#           -fno-sanitize-recover=undefined (as MIE's own fuzz targets); no -DNDEBUG, so YARA's own assert()s are
#           live. Give it the shipped build's OpenSSL through OPENSSL_ROOT_DIR (CI: vcpkg's).
#   shared: finds the system OpenSSL unless OPENSSL_ROOT_DIR says otherwise (the shipped build links vcpkg's);
#           libcrypto serves YARA's hash and pe modules, which MIE's rules do not import.
# Modules: MIE's manifest feature "rules" depends on plain "yara", and the port has no default features, so the
# cuckoo and dotnet modules are off in the shipped build; they are off here too (not passed). Each build prints
# the compile definitions it used, which must be exactly -DHAVE_LIBCRYPTO -DUSE_LINUX_PROC -DHASH_MODULE.
#
# WORK receives the archive and the build tree; PREFIX receives the installed library and headers. Nothing
# outside them is written. The archive is checked against the pinned SHA-512 before it is unpacked.
set -euo pipefail

mode="${1:-}"; work="${2:-}"; prefix="${3:-}"
case "$mode" in shared|fuzz) ;; *) echo "usage: $0 shared|fuzz WORK PREFIX" >&2; exit 2;; esac
[ -n "$work" ] && [ -n "$prefix" ] || { echo "usage: $0 shared|fuzz WORK PREFIX" >&2; exit 2; }

engine="$(cd "$(dirname "$0")/.." && pwd)"
port="$engine/vcpkg-ports/yara"
pins="$engine/third_party/pins.json"
version=$(jq -r '.libraries.yara.expected_version' "$pins")
url=$(jq -r '.libraries.yara.source_archive' "$pins")
sha512=$(jq -r '.libraries.yara.source_archive_sha512' "$pins")
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] && [[ "$sha512" =~ ^[0-9a-f]{128}$ ]] || { echo "pins.json: bad yara pin" >&2; exit 2; }
# The port must name the same version and archive hash as pins.json.
grep -q "\"version\": \"$version\"" "$port/vcpkg.json" || { echo "the port's version is not $version" >&2; exit 2; }
grep -q "SHA512 $sha512" "$port/portfile.cmake" || { echo "the port's SHA512 is not the pinned one" >&2; exit 2; }

mkdir -p "$work" "$prefix"
work="$(cd "$work" && pwd)"; prefix="$(cd "$prefix" && pwd)"
archive="$work/yara-v$version.tar.gz"
echo "libyara $version, $mode build; archive $url"
curl -sS -L --fail --retry 3 --max-time 300 -o "$archive" "$url"
got=$(sha512sum "$archive" | cut -d' ' -f1)
echo "archive sha512 $got"
[ "$got" = "$sha512" ] || { echo "the archive's SHA-512 is not the pinned one" >&2; exit 1; }

src="$work/yara-$version"
rm -rf "$src"
tar -xzf "$archive" -C "$work"
[ -f "$src/libyara/include/yara/libyara.h" ] || { echo "unexpected archive layout" >&2; exit 1; }
(cd "$src" && patch -p1 --forward --batch < "$port/Disable-module-elf.patch")
echo "patch applied: Disable-module-elf.patch sha256 $(sha256sum "$port/Disable-module-elf.patch" | cut -d' ' -f1)"
cp "$port/CMakeLists.txt" "$src/CMakeLists.txt"
echo "recipe: the port's CMakeLists.txt sha256 $(sha256sum "$port/CMakeLists.txt" | cut -d' ' -f1)"
grep -E 'define YR_(MAJOR|MINOR|MICRO)_VERSION' "$src/libyara/include/yara/libyara.h"

build="$work/build-$mode"
rm -rf "$build"
common=(-S "$src" -B "$build" -DDISABLE_INSTALL_TOOLS=ON -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
        "-DCMAKE_INSTALL_PREFIX=$prefix")
if [ "$mode" = shared ]; then
    cmake "${common[@]}" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON
else
    flags="-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined,fuzzer-no-link -fno-sanitize-recover=undefined"
    CC=clang cmake "${common[@]}" -DCMAKE_BUILD_TYPE=None -DBUILD_SHARED_LIBS=OFF \
        "-DCMAKE_C_FLAGS=$flags" -DCMAKE_POSITION_INDEPENDENT_CODE=ON
fi
cmake --build "$build" --target libyara --parallel "${MIE_BUILD_JOBS:-4}"
cmake --install "$build"

# The compile command of one libyara source, and its definitions.
command=$(jq -r '[.[] | select(.file | endswith("libyara/ahocorasick.c"))][0].command' "$build/compile_commands.json")
echo "compile command (libyara/ahocorasick.c): $command"
defines=$(tr ' ' '\n' <<< "$command" | grep -E '^-D' | grep -v -E '^-Dlibyara_EXPORTS$' | sort | tr '\n' ' ')
echo "compile definitions: $defines"
expected="-DHASH_MODULE -DHAVE_LIBCRYPTO -DUSE_LINUX_PROC "
if [ "$mode" = shared ]; then expected="-DHASH_MODULE -DHAVE_LIBCRYPTO -DNDEBUG -DUSE_LINUX_PROC "; fi
[ "$defines" = "$expected" ] || { echo "unexpected definitions (expected: $expected)" >&2; exit 1; }

[ -f "$prefix/include/yara.h" ] && [ -f "$prefix/include/yara/libyara.h" ] || { echo "headers not installed" >&2; exit 1; }
# The port installs libyara/include without its tlshc folder (PATTERN "tlshc" EXCLUDE); everything else must
# be the archive's.
diff -r -x tlshc "$src/libyara/include" "$prefix/include" > /dev/null || { echo "installed headers differ from the source" >&2; exit 1; }
echo "installed headers: the archive's libyara/include, without tlshc (as the port installs them)"
libdir="$prefix/lib"; [ -d "$libdir" ] || libdir="$prefix/lib64"
if [ "$mode" = shared ]; then
    lib=$(find "$libdir" -maxdepth 1 -name 'liblibyara.so*' -type f | head -1)
    [ -n "$lib" ] || { echo "no liblibyara.so in $libdir" >&2; exit 1; }
    # yara-python links -lyara: give it the name it looks for, pointing at the one library built here.
    ln -sf "$(basename "$lib")" "$libdir/libyara.so"
else
    lib="$libdir/liblibyara.a"
    [ -f "$lib" ] || { echo "no liblibyara.a in $libdir" >&2; exit 1; }
fi
echo "library: $lib sha256 $(sha256sum "$lib" | cut -d' ' -f1)"
echo "LIBYARA_PREFIX=$prefix"
