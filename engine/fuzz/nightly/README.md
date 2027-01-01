# Nightly fuzzing on a cluster node

GitHub Actions fuzzes every push for 60 seconds per target. The reviewer's line is one hour per
target; it is met by this nightly job on a cluster node, the nightly host (agreed 2026-11-23,
B-3551), which costs no Actions minutes.

Status: RUNNING; nightly records exist from at least the night of 2026-11-25. A night counts only from its own records: every fuzz
target PASS and every parity test PASS (`check_night.sh`). Which nights count toward a gate is the
reviewer's ruling, not this file's.

## What runs

`run_nightly.sh` fetches branch `cpp/stage1` into its own clone (fetch only, it never pushes),
writes the commit it builds into the build log (`commit: <id>`), builds the fuzz targets with
clang, libFuzzer, AddressSanitizer and UndefinedBehaviorSanitizer from the vcpkg commit that
`.github/workflows/engine.yml` pins, and runs every target for one hour, each on its own core, all
at the same time.

Targets: `fuzz_frame` (the channel frame decoder), `fuzz_pe` (the reader for Windows executables),
`fuzz_zip` and `fuzz_tar` (the archive readers) and `fuzz_signature` (the signature check). A new
target is added to `TARGETS` in the script and to the `CPUQuota` of the unit.

## Second part of the night: parity on 200,000 damaged executables and archives

After the fuzzing the same script builds the engine's three probes (normal build, system compiler,
same pinned vcpkg) and runs `engine/tests/pe_parity.py`, `engine/tests/pe_analysis_parity.py` and
`engine/tests/archive_parity.py` (the tests every push runs on fewer variants) on at least 200,000
damaged variants each (B-3620, B-3628), side by side, with a seed taken from the date, so every
night tries different damage. The seed is in the log and in the record, so any night can be
repeated, e.g. `MIE_PE_SEED=<seed> MIE_PE_TOTAL_VARIANTS=200000 python engine/tests/pe_parity.py
<probe> <repository>`, or for the archives `MIE_ARCHIVE_SEED=<seed> MIE_ARCHIVE_VARIANTS=200000`.
The manual run of `engine.yml` re-runs a night's archive seed on Linux (`archive_seed`).

The reference side must run on Python 3.12.16 (the archive readers copy CPython 3.12.16): set
`MIE_PARITY_PYTHON` to a 3.12.16 interpreter (for example `uv python install 3.12.16` and
`MIE_PARITY_PYTHON=$(uv python find 3.12.16)`). With any other version the parity part is recorded
FAILED with the version and not run. Its virtual environment is `venv-3.12.16/` under the work
folder, with `pefile==2024.8.26` and the reference's YARA binding, yara-python 4.5.4 built against
libyara 4.6.0 by `engine/tools/install_yara_reference.sh` (the archive test builds the reference's
own engine; the build needs jq, patch, cmake and the OpenSSL and Python headers); creating it the
first time needs the Python package index and GitHub. The interpreter's version
is printed into `parity-build.log`.

Every input that differs, in each of the three parity tests, is listed with its SHA-256 in
`notes.jsonl` of `<run folder>/archive-diffs/`, `pe-diffs/` or `pe-analysis-diffs/` (file, what was
done, why, SHA-256, seed, size, kept) and copied there until 256 MiB per test, and so is every
input of a batch on which the probe failed or gave unreadable lines (B-4454); past the cap it is
listed "not kept (cap)" (B-4448; incident INC-2026-11-29-MIE-INPUTS, where the inputs of the night of
2026-11-25 were not kept). They are generated test files, harmless. Each difference in the log
carries its SHA-256, and for a zip the LZMA dictionary sizes; one that the known difference KD-1
explains exactly is listed `KNOWN KD-1` with its SHA-256 and dictionary size and does not fail the
night (the reviewer's ruling of 2026-11-29); their number is in the record, also when 0.

Part 2 stops cleanly at a wall-clock deadline, `MIE_PARITY_DEADLINE_UTC` (HH:MM UTC, the next such
time after the start; the script's default is `02:45`, empty for none): no new batch is started
after it, and a test stopped there is recorded `INCOMPLETE` with the number of damaged variants it
compared. An INCOMPLETE test does not pass.

A record of kind `parity` has `runs` = damaged variants compared, `seed`, and the test's last line
in `detail`. PASS needs exit code 0 AND at least the required number of variants. How long
200,000 variants take varies with the night's load and seed; it is not a fixed figure.

## What it leaves, in the work folder (`MIE_FUZZ_WORK`)

| Path | Content |
|---|---|
| `records.jsonl` | one line per night and target: night, start time, commit, target, result (PASS, FAILED or INCOMPLETE), runs, seconds asked, seconds run (fuzz targets: the wall-clock seconds of the target's process, measured by the script), log path, SHA-256 of the log, detail, host. Never rewritten, only appended |
| `runs/<start time>/` | build log (with the build-environment lines and `commit:`), `parity-build.log`, one log per target and per parity test, the kept differing inputs; the last 30 nights are kept |
| `corpus/<target>/` | the growing corpus, kept between nights |
| `crashes/<start time>-<target>/` | every crash, sanitizer or time-limit input, kept for ever |

Exit code: 0 only if every target ended with no crash, no sanitizer report and no input over the
time limit, and every parity test passed; non-zero otherwise, so the systemd unit shows as failed.

A commit counts as fuzzed only if `records.jsonl` holds a PASS record for that commit or for a
later commit that contains it.

## Missed or failed nights

`check_night.sh [date]` prints one line per fuzz target and per parity test for a night: PASS,
FAILED or MISSED (no record). The job itself cannot post anywhere; the operator posts a missed or
failed night from this line.

## Resources

- Cores: one per target while fuzzing (five); then one per parity test (three) for the second part;
  the build before it uses all cores for a few minutes. Other work on the same host is declared for
  the night's record; under load a night still fails on any crash, timeout, out-of-memory kill,
  difference or unfinished step, and executions are not compared with nights without that load.
- Memory: libFuzzer's limit is 2 GiB per target (`-rss_limit_mb=2048`), and the unit caps the whole
  job at 6 GiB (`MemoryMax=6G`). Five targets at their limit would be 10 GiB, over the cap: the
  measured peak so far is about 0.5 GiB per target (night of 2026-11-29), and an out-of-memory kill
  would show as a FAILED target, not as a crash input.
- Disk: the vcpkg checkout and cache, the build tree, logs, corpus and kept inputs; size NOT MEASURED.
- Time: starts 21:30 UTC (the timer); the parity part stops at the deadline (02:30 UTC on the nightly
  host); the unit stops the whole job before 03:00.
- Network: outgoing only (git fetch of the repository and of vcpkg, vcpkg's source downloads, the
  Python package index the first time).
- Needs on the node, none installed by the job: git, cmake, a build tool, clang with libFuzzer
  (compiler-rt), python3, curl, zip, unzip, tar, pkg-config, flock.

## Install (as the node's normal user, no root)

    mkdir -p ~/mie-fuzz ~/.config/systemd/user
    cp run_nightly.sh check_night.sh ~/mie-fuzz/
    cp mie-fuzz.service mie-fuzz.timer ~/.config/systemd/user/
    systemctl --user daemon-reload
    systemctl --user enable --now mie-fuzz.timer
    loginctl enable-linger "$USER"     # so the timer runs without a login session (needs the node's admin once)

Set `MIE_FUZZ_WORK` in the unit to the host's work folder. The nightly host adds drop-ins under
`~/.config/systemd/user/mie-fuzz.service.d/`:
- the parity deadline (`MIE_PARITY_DEADLINE_UTC=02:30`);
- the parity Python (`MIE_PARITY_PYTHON`, a 3.12.16 interpreter);
- a clean environment (it unsets compiler-cache and vcpkg variables);
- a stop before 03:00 (`TimeoutStartSec=5h15min`).

The 24 hours per target before a release candidate: `MIE_FUZZ_SECONDS=86400 ~/mie-fuzz/run_nightly.sh`,
started by hand under a slot.
