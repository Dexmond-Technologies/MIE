#!/usr/bin/env python3
"""Regenerate named inputs of archive_parity's generator and print their SHA-256; optionally
compare just those inputs between the engine's probe and the Python reference.

Why (reviewer r-01, item 15 of node4's night checklist, rulings B-4448 and its 3(c) terms,
2026-11-29): node4's own bytes of three tar_sparse inputs of the night of 2026-11-25 (seed
20261125) were not kept (incident INC-2026-11-29-MIE-INPUTS). Regenerating them on node4 and on
CI and comparing the hashes shows whether CI's result covers node4's inputs. That is a
REGENERATION, NOT THE ORIGINAL BYTES, and must be called so wherever it is reported.

No generator or reference code is copied here: the given archive_parity.py is loaded and its own
all_cases, reference_view, build_engine and run_probe are called. Nothing is kept on disk.

usage:
  variant_hash.py ARCHIVE_PARITY_PY REPO SEED VARIANTS NUMBER [NUMBER ...]
  variant_hash.py --compare PROBE ARCHIVE_PARITY_PY REPO SEED VARIANTS NUMBER [NUMBER ...]
    ARCHIVE_PARITY_PY  the archive_parity.py whose generator (and reference view) is used
    REPO               a checkout with engine/tools/parity/make_set_s.py (and, for --compare, the
                       reference: dexmond_mie, rules/, data/reputation.json)
    SEED VARIANTS      as MIE_ARCHIVE_SEED and MIE_ARCHIVE_VARIANTS of the night
    NUMBER             input numbers (the 5-digit prefix of the name, e.g. 125697)
    --compare PROBE    also run those inputs through PROBE (mie-archive-probe) and the reference
                       (Linux only), and print the differences found among them

Prints first the generator file's SHA-256, Python's version, and the zlib (runtime), bz2 and lzma
library versions with where each was read (Python exposes no bz2 or lzma version: they are read
through ctypes and labelled; B-4448 point 1), then per number:
  INPUT <number> name <name> damage '<what was done>' sha256 <hex>; base <label> sha256 <hex>
and with --compare, per number "SAME <number> sha256 <hex>" or "DIFFERENT <number> ..." and a
last line "variant_hash: <n> differences among <k> inputs". The generator's own lines (seed,
lzma bases) are printed too, as it prints them.
Exit 0; 1 if a number was not produced or (--compare) any difference or probe failure; 2 on a
usage error.
"""
import ctypes
import ctypes.util
import hashlib
import importlib
import importlib.util
import os
import platform
import random
import sys
import tempfile
import zlib


def file_sha256(path):
    try:
        with open(path, 'rb') as f:
            return hashlib.sha256(f.read()).hexdigest()
    except (OSError, TypeError) as e:
        return f'unreadable ({e})'


def loaded_library(fragment):
    """The shared library this process has loaded whose file name contains `fragment`, from
    /proc/self/maps (Linux), or None."""
    try:
        with open('/proc/self/maps', encoding='ascii', errors='replace') as f:
            for line in f:
                fields = line.split()
                path = fields[-1] if len(fields) >= 6 else ''
                if fragment in os.path.basename(path):
                    return path
    except OSError:
        pass
    return None


def library_version(module_name, fragment, symbol, name):
    """The version of the C library behind Python's bz2 or lzma module, with where it was read.
    Python itself does not expose these versions; the function is called through ctypes: first
    in the extension module (a library linked into it statically), then in the shared library
    this process actually loaded, then in what ctypes.util.find_library names (labelled: that may
    not be the library the module uses)."""
    module = importlib.import_module(module_name)
    extension = getattr(module, '__file__', None)
    tried, places = [], []
    if extension:
        places.append(('linked into ' + extension, extension))
    loaded = loaded_library(fragment)
    if loaded:
        places.append(('shared library loaded by this process ' + loaded, loaded))
    found = ctypes.util.find_library(name)
    if found:
        places.append((f'find_library({name!r}) = {found} (NOT shown to be the one {module_name} uses)', found))
    for where, path in places:
        try:
            function = getattr(ctypes.CDLL(path), symbol)
        except (OSError, AttributeError):
            tried.append(where)
            continue
        function.restype = ctypes.c_char_p
        return f'{function().decode("ascii", "replace")} (from {where})'
    return 'NOT READ' + (f' (no {symbol} in: {"; ".join(tried)})' if tried else '')


def environment_lines(script):
    extensions = []
    for module_name in ('_bz2', '_lzma', 'zlib'):
        path = getattr(importlib.import_module(module_name), '__file__', None)
        extensions.append(f'{module_name} {path} sha256 {file_sha256(path)}' if path else f'{module_name} built in')
    return [
        f'generator {script} sha256 {file_sha256(script)}',
        f'python {platform.python_version()} ({sys.executable})',
        f'zlib runtime {zlib.ZLIB_RUNTIME_VERSION}, compiled against {zlib.ZLIB_VERSION}',
        f'bz2 library {library_version("_bz2", "libbz2", "BZ2_bzlibVersion", "bz2")}',
        f'lzma library {library_version("_lzma", "liblzma", "lzma_version_string", "lzma")}',
        'extensions: ' + '; '.join(extensions),
    ]


def load_generator(script, probe, repo, seed, variants):
    # The module reads these when it is loaded (sys.argv: probe or --reference-only, repository).
    os.environ['MIE_ARCHIVE_SEED'] = seed
    os.environ['MIE_ARCHIVE_VARIANTS'] = variants
    for name in ('MIE_ARCHIVE_KEEP_DIFFS', 'MIE_ARCHIVE_REFERENCE_OUT', 'MIE_ARCHIVE_REFERENCE_IN',
                 'MIE_PARITY_DEADLINE_UNIX'):
        os.environ.pop(name, None)
    sys.argv = [script, probe or '--reference-only', repo]
    spec = importlib.util.spec_from_file_location('archive_parity_generator', script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def generate(module, wanted):
    """[(number, name, data, note)] for the wanted numbers, printing each with its base."""
    bases, left, found = {}, set(wanted), []
    for name, data, note in module.all_cases(random.Random(module.SEED)):
        number = int(name.split('_', 1)[0])
        if note == 'base':
            bases[name.split('_', 1)[1][:-len('.bin')]] = data
        if number in left:
            left.discard(number)
            label = note.split(':', 1)[0] if note != 'base' else name.split('_', 1)[1][:-len('.bin')]
            base = bases.get(label)
            base_text = (f'base {label} sha256 {hashlib.sha256(base).hexdigest()}' if base is not None
                         else f'base {label!r} not found by label')
            print(f'INPUT {number} name {name} damage {note!r} sha256 {hashlib.sha256(data).hexdigest()}; {base_text}')
            found.append((number, name, data, note))
        if not left:
            break
    make_set_s = sys.modules.get('make_set_s')
    if make_set_s is not None:
        print(f'set S generator {make_set_s.__file__} sha256 {file_sha256(make_set_s.__file__)}')
    for number in sorted(left):
        print(f'NOT PRODUCED  {number:05d}: the generator gave no input with this number')
    return found, left


def compare(module, found):
    """Runs the found inputs through the probe and the reference, the way archive_parity's main
    does (its own run_probe, build_engine and reference_view). Returns the number of differences."""
    if not module.LINUX:
        print('NOT RUN  --compare: the reference view is defined on Linux only')
        return 1
    differences = 0
    with tempfile.TemporaryDirectory(prefix='mie-vh-') as work:
        engine = module.build_engine(work)
        from dexmond_mie import core
        case_dir, temp_parent = os.path.join(work, 'cases'), os.path.join(work, 't')
        os.mkdir(case_dir)
        os.mkdir(temp_parent)
        # the length of the reference's temporary folder, measured as archive_parity's main does
        sample = tempfile.mkdtemp(prefix='dexmond_arc_', dir=temp_parent)
        temp_dir_length = len(os.fsencode(os.path.realpath(sample)))
        os.rmdir(sample)
        for _, name, data, _ in found:
            with open(os.path.join(case_dir, name), 'wb') as f:
                f.write(data)
        got, unreadable, code = module.run_probe(case_dir, temp_dir_length)
        if code != 0 or unreadable:
            print(f'FAIL  the probe ended with exit code {code}, {unreadable} unreadable lines')
            differences += 1
        for number, name, data, note in found:
            want = module.reference_view(engine, core, os.path.join(case_dir, name), temp_parent)
            have = got.get(name)
            fields = [f for f in module.FIELDS if f in want and (have is None or want[f] != have.get(f))]
            digest = hashlib.sha256(data).hexdigest()
            if have is None or fields:
                differences += 1
                print(f'DIFFERENT {number} sha256 {digest}: fields {fields or "no line from the probe"}\n'
                      f'      reference: {module.show(want)}\n      C++:       {module.show(have)}')
            else:
                print(f'SAME {number} sha256 {digest}: {", ".join(f for f in module.FIELDS if f in want)} equal; '
                      f'reference {module.show(want)}')
    print(f'variant_hash: {differences} differences among {len(found)} inputs')
    return differences


def main():
    args = sys.argv[1:]
    probe = None
    if args[:1] == ['--compare']:
        if len(args) < 2:
            print(__doc__)
            return 2
        probe, args = os.path.abspath(args[1]), args[2:]
    if len(args) < 5:
        print(__doc__)
        return 2
    script, repo, seed, variants = os.path.abspath(args[0]), os.path.abspath(args[1]), args[2], args[3]
    try:
        wanted = {int(n) for n in args[4:]}
        int(seed), int(variants)
    except ValueError:
        print(__doc__)
        return 2
    print('\n'.join(environment_lines(script)))
    module = load_generator(script, probe, repo, seed, variants)
    print(f'seed {module.SEED}; variants asked {variants}; numbers {", ".join(str(n) for n in sorted(wanted))}')
    print('REGENERATED inputs, not original bytes')
    found, left = generate(module, wanted)
    failed = bool(left)
    if probe is not None:
        failed = compare(module, found) != 0 or failed
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
