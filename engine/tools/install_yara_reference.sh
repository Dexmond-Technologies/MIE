#!/usr/bin/env bash
# Installs the parity reference's binding to YARA into one Python: yara-python (pinned sdist) built against a
# shared libyara made from the same source, patch and recipe as MIE's own YARA (reviewer's condition M-5,
# restated 2026-12-14). Test only; Linux only.
#
#   engine/tools/install_yara_reference.sh PYTHON WORK SDIST_SHA256
#
# PYTHON: the interpreter to install into (its platlib gets the extension module "yara").
# WORK: an empty work folder (archive, build trees, the library's prefix under WORK/prefix).
# SDIST_SHA256: the sdist's SHA-256 as the calling CI step states it; it must equal pins.json's.
#
# Steps, each printed: libyara (engine/tools/build_libyara.sh shared); the sdist, checked; its bundled YARA headers
# replaced by the archive's (checked equal); setuptools at the pinned version; setup.py build_ext --dynamic-linking
# against the prefix (the compile line is printed); the module copied into PYTHON's platlib. Then the checks:
# the module defines no yr_* symbol and imports yr_initialize and yr_compiler_create (it carries no libyara of its
# own); yara.YARA_VERSION equals pins.json's YARA version; the loaded libyara is the prefix's (/proc/self/maps,
# ldd); the SHA-256 of the library and of the module. Any failure stops with exit 1.
set -euo pipefail

py="${1:-}"; work="${2:-}"; stated_sha256="${3:-}"
[ -n "$py" ] && [ -n "$work" ] && [ -n "$stated_sha256" ] || { echo "usage: $0 PYTHON WORK SDIST_SHA256" >&2; exit 2; }
engine="$(cd "$(dirname "$0")/.." && pwd)"
pins="$engine/third_party/pins.json"
yara_version=$(jq -r '.libraries.yara.expected_version' "$pins")
sdist_url=$(jq -r '.yara_python_reference.sdist' "$pins")
sdist_sha256=$(jq -r '.yara_python_reference.sdist_sha256' "$pins")
binding_version=$(jq -r '.yara_python_reference.version' "$pins")
setuptools_version=$(jq -r '.yara_python_reference.setuptools' "$pins")
[ "$stated_sha256" = "$sdist_sha256" ] || { echo "the step's sdist SHA-256 is not pins.json's ($sdist_sha256)" >&2; exit 1; }

mkdir -p "$work"
work="$(cd "$work" && pwd)"
prefix="$work/prefix"

echo "=== 1. libyara $yara_version, shared, from the pinned archive with the port's patch and recipe"
bash "$engine/tools/build_libyara.sh" shared "$work/libyara" "$prefix"
libdir="$prefix/lib"; [ -d "$libdir" ] || libdir="$prefix/lib64"
src="$work/libyara/yara-$yara_version"

echo "=== 2. yara-python $binding_version sdist, its bundled headers replaced by the archive's"
mkdir -p "$work/sdist"
curl -sS -L --fail --retry 3 --max-time 120 -o "$work/sdist/yara_python-$binding_version.tar.gz" "$sdist_url"
got=$(sha256sum "$work/sdist/yara_python-$binding_version.tar.gz" | cut -d' ' -f1)
echo "sdist sha256 $got"
[ "$got" = "$sdist_sha256" ] || { echo "the sdist's SHA-256 is not the pinned one" >&2; exit 1; }
tar -xzf "$work/sdist/yara_python-$binding_version.tar.gz" -C "$work/sdist"
tree="$work/sdist/yara_python-$binding_version"
grep -E 'define YR_(MAJOR|MINOR|MICRO)_VERSION' "$tree/yara/libyara/include/yara/libyara.h" | sed 's/^/bundled (replaced): /'
rm -rf "$tree/yara/libyara/include"
cp -r "$src/libyara/include" "$tree/yara/libyara/include"
diff -r "$src/libyara/include" "$tree/yara/libyara/include" > /dev/null
echo "the binding's headers are the archive's $yara_version headers"

echo "=== 3. build the binding with --dynamic-linking against the prefix"
"$py" -m pip install --quiet --disable-pip-version-check "setuptools==$setuptools_version"
"$py" -m pip list --disable-pip-version-check 2>/dev/null | grep -i -E '^(setuptools|pip) '
(cd "$tree" && "$py" setup.py build_ext --dynamic-linking -I "$prefix/include" -L "$libdir" -R "$libdir")
built=$(find "$tree/build" -name 'yara*.so' | head -1)
[ -n "$built" ] || { echo "no built module" >&2; exit 1; }
platlib=$("$py" -I -c 'import sysconfig; print(sysconfig.get_paths()["platlib"])')
module="$platlib/$(basename "$built")"
cp "$built" "$module"
echo "module: $module"

echo "=== 4. checks"
if nm -D --defined-only "$module" | grep -E ' [TtWw] yr_'; then
    echo "the module DEFINES yr_* symbols: it carries its own libyara" >&2; exit 1
fi
echo "defined yr_* symbols: none"
for symbol in yr_initialize yr_compiler_create; do
    nm -D --undefined-only "$module" | grep -q -E " U $symbol\$" || { echo "the module does not import $symbol" >&2; exit 1; }
    echo "imported: $symbol"
done
(cd / && "$py" -I - "$prefix" "$yara_version") <<'PY'
import sys
import yara
prefix, expected = sys.argv[1], sys.argv[2]
maps = sorted({line.split()[-1] for line in open('/proc/self/maps') if 'yara' in line and '/' in line})
print('yara module', yara.__file__, '__version__', getattr(yara, '__version__', '?'), 'YARA_VERSION', yara.YARA_VERSION)
print('loaded:', maps)
if yara.YARA_VERSION != expected:
    sys.exit(f'YARA_VERSION is {yara.YARA_VERSION}, expected {expected}')
libs = [m for m in maps if 'libyara' in m]
if not libs or not all(m.startswith(prefix + '/') for m in libs):
    sys.exit('the loaded libyara is not the one built here')
PY
ldd "$module" | grep -E 'yara|crypto|ssl'
sha256sum "$(readlink -f "$libdir/libyara.so")" "$module"
echo "REFERENCE: yara-python $binding_version (sdist $sdist_sha256), headers and library YARA $yara_version"
