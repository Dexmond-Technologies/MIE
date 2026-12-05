# The four frozen interfaces of the stage 1 engine (version 1)

"Frozen" means: the parallel tracks build against these. A change needs a new version number
and a note here; nothing is changed silently.

Status: written in week 0. Interfaces 1 to 3 have code and tests. Interface 4 is data only:
no C++ code computes a score or a verdict yet (the synthetic parity set comes first).

## 1. Finding format

One piece of evidence. C++: `mie::Finding` in `include/mie/result.hpp`.

| field | type | meaning |
|---|---|---|
| `category` | text | a row of the scoring table, for example `high_entropy` |
| `family` | text | family the weight counts in; empty = the category's default family |
| `weight` | whole number | points |
| `description` | text | for people |
| `floor` | true/false | true: raises the score to at least `weight` instead of adding to it |

## 2. Result format (schema version 1)

What one scan says about one subject. C++: `mie::ScanResult`. JSON through `mie::to_json` /
`mie::from_json`: keys sorted, no white space, so equal results are equal bytes; the reader
refuses unknown fields, wrong types and unknown schema versions.

| field | type | meaning |
|---|---|---|
| `schema_version` | 1 | |
| `subject.kind` | `file` | stage 2 adds further kinds; the other fields stay |
| `subject.sha256` | text | identity of the file |
| `subject.display_name` | text | for people; never used as a path |
| `state` | `scanned`, `not_fully_scanned`, `not_scanned` | `not_fully_scanned`: a limit, a crash or an unsupported part cut the scan; such a result is never CLEAN. `not_scanned`: refused or unreadable; no score |
| `reason` | text | why the state is not `scanned`; empty otherwise |
| `score` | whole number | 0 to 100 |
| `verdict` | text | the reference's verdict texts; empty until a scorer exists |
| `findings` | list of findings | |
| `hashes.md5`, `hashes.sha1`, `hashes.sha256` | lower-case hex | |
| `size` | whole number | bytes |
| `engine.version` | text | version of the engine that produced the result |
| `engine.profile` | `parity` or `stage1` | which set of rules and switches was used; `parity` never ships |
| `rules.state` | `ON`, `DEGRADED`, `OFF` | state of the rule set the scan ran with |
| `rules.sha256` | lower-case hex, or empty when rules are `OFF` | hash of the rule set: SHA-256 over one line per loaded rule file, sorted by file name, each line `<file name> <SHA-256 of the file>` and a line feed |

Rules every result obeys (`mie::consistent`; the reader refuses a result that breaks one; added
in week 0 on the reviewer's condition W-1, board B-3551, before any track built against the format):
- A scan with rules `DEGRADED` or `OFF` is never `scanned`: it is `not_fully_scanned` (or
  `not_scanned`). It can therefore never be shown as a clean result.
- A state other than `scanned` carries a `reason`; `scanned` carries none.
- `not_scanned` carries no score, no verdict and no findings.
- Rules `OFF` carries no rule-set hash.

## 3. Channel messages (protocol version 1)

How the interface and the command line talk to the service. There is no network listener.

Transport:
- Windows: named pipe `\\.\pipe\DexmondMIE.<user SID>.service`, byte mode, created with the
  current user as owner and as the only entry of the access list, remote clients rejected,
  first instance exclusive (this is also the single-instance rule). A client checks that the
  pipe it opened is owned by the current user before it sends anything; the service checks that
  the client process runs as the current user. A pipe of this name made by another account is
  reported as an error, not as "already running". Known limit of version 1: the name is
  predictable, so another account on the same computer can take it first and keep this user's
  service from starting (it cannot read or answer anything); an unpredictable per-session name
  part is planned.
- Linux, macOS: Unix-domain socket `service.sock` in `$XDG_RUNTIME_DIR/dexmond-mie/`; when that
  variable is not set, in `$XDG_CACHE_HOME/dexmond-mie/` or `$HOME/.cache/dexmond-mie/`. Never
  under a shared directory such as `/tmp`, where another account could take the name first. The directory must be a real
  directory owned by the user with no access for anyone else: the service creates it 0700, the
  client checks it. The service checks the user id of every peer. Single instance: an exclusive
  lock on `service.sock.lock`.

Frame: 4 bytes, the length of the JSON text, big-endian; then the JSON text in UTF-8.
Length 0 and lengths above 1 MiB (1,048,576) are refused before any text is read.
Nesting deeper than 32 is refused before parsing.

JSON text: one object with exactly these fields; any other field is refused, not ignored.

| field | type | meaning |
|---|---|---|
| `v` | 1 | protocol version |
| `id` | non-negative whole number | chosen by the requester; the response carries the same |
| `type` | `request`, `response`, `event` | |
| `op` | 1 to 64 characters of `a-z 0-9 . _ -` | operation name |
| `body` | object, optional | parameters or answer; a response body carries `ok` true/false |

Operations of version 1:

| op | built | request body | response body |
|---|---|---|---|
| `ping` | yes | none | `{"ok":true,"pong":true}` |
| `status` | yes | none | `ok`, `service`, `version`, `protocol`, `result_schema`, `pid`, `engine` (`starting` until the first worker is ready, then `ready`, or `unavailable` when no worker could be made ready), `engine_detail` (why, when unavailable), `monitoring` (`false` by default; `true` only when folder watching is explicitly opted in), `watched_folders` (array of up to 16 absolute UTF-8 folder paths; empty by default), `rules` (`ON`, `DEGRADED`, `OFF`), `profile`, `rules_sha256` (both empty when unavailable), `reputation_sha256` (the reputation list pinned into this build), `trusted_publishers_sha256` (the publisher list pinned into this build), `signature_check` (how the publisher cap's second check works on this system, including what it does not do: online revocation) |
| `shutdown` | yes | none | `{"ok":true,"stopping":true}` |
| `scan` | yes (S4) | `{"path": text}`: exactly this field; UTF-8; an absolute path | `{"ok":true,"result":` a result in format 2 `,"measured":{"total_ms","worker_run_ms","wait_ready_ms","peak_memory_bytes","attempts"}}` (`measured`: numbers the service measured for this file, milliseconds and bytes; 0 where not known; not part of the result format). Refused: `{"ok":false,"error":E}` with E = `bad_request`, `bad_path` (empty, NUL, longer than 32,767 bytes), `path_not_absolute`, `engine_starting` (still starting after 120 s), `engine_unavailable` (with `detail`), `answer_not_sent` (the result did not fit a frame). A path that cannot be opened as a regular file (missing, link, folder, device) is not an error: its result is `not_scanned` with the reason. |
| `quarantine.list` | yes (S6) | none | `{"ok":true,"items":[{id, original_path, sha256, size, quarantined_at, verdict, score, removal, damaged, damage}]}` (`original_path`: its folder resolved at quarantine time; `removal`: set in an add answer, how the original was removed), newest first; damaged items (a file of the pair missing or unreadable) are listed, never dropped |
| `quarantine.add` | yes (S6) | `{"path", "sha256", "confirm": true, "verdict"?, "score"?}`: `sha256` from the user's scan | `{"ok":true,"item":{...}}`. Refused: `confirmation_required`, `bad_request`, `bad_path`, `path_not_absolute`, `quarantine_unavailable`, `refused` (with `detail`: not a regular file or a link, in use by another program (Windows), changed since the scan, ...); the original is then untouched |
| `quarantine.restore` | yes (S6) | `{"id", "confirm": true}` | `{"ok":true,"restored_to": path}` (the original name, or `name.restored`, `.restored.1`, ...). Never marks the file as trusted (D-6). Refused when a folder of the path is a link or junction or no longer exists; the item is then kept |
| `quarantine.delete` | yes (S6) | `{"id", "confirm": true}` | `{"ok":true}` |
| `watch.status` | yes (v1.1) | none | `{"ok":true,"monitoring":bool,"watched_folders":[...],"max_watched_folders":16,"pending_events":N,"events_observed":N,"scans_dispatched":N}` (`monitoring` is `false` by default) |
| `watch.configure` | yes (v1.1) | `{"enabled":bool,"watched_folders"?:[...],"debounce_ms"?:int}` (opt-in; `enabled=false` stops watching; `enabled=true` requires 1 to 16 existing non-symlink absolute directory paths) | `{"ok":true,"monitoring":bool,"watched_folders":[...]}` or `{"ok":false,"error":...,"detail":...}` |
| `trusted.list`, `trusted.add`, `trusted.remove` | no (reserved) | | |
| anything else | | | `{"ok":false,"error":"unknown_op"}` |

Events (`type` = `event`, service to client) are reserved for scan progress and alerts.

The service listens as soon as its data is checked and answers ping and status at once; its
own loop then makes the first worker ready (status `starting` meanwhile; a scan asked for then
waits for it, at most 120 s). It gives the first worker 30 s before asking the worker host to
decide, which then waits at most its own ready time-out.

Network and device paths (S4-3). The service opens the path it is given with the user's own
rights, like any program of that user. On Windows a network path (`\\server\share\...`) is
therefore read over the network by the operating system for the service; MIE itself makes no
network connection, and the worker gets only the open handle (whether the confined worker's
reads through that handle work for a network file is NOT MEASURED). A path that names a device or a
pipe (`\\.\...`) is refused after it is opened, because it is not a regular file
(`not_scanned`). On Linux a file on a network mount is read the same way.

The service answers one request at a time; a scan holds the channel until its answer is sent
(at most the worker's time limit plus waiting for a ready worker). It closes a connection that
sends nothing for 5 seconds.

**The service's data (S3, S4).** At start `mie-service` reads `data/` next to itself (or
`--data DIR`): `scoring.json`, `reputation.json` and `rules/`. It starts only if these bytes are
exactly the files pinned into the build (`mie/data_pins.hpp`; nothing missing, nothing changed,
no further rule file). Otherwise it exits with code 7 before it listens. Exit codes of
`mie-service`: 0 stopped, 2 usage or channel error, 3 already running, 5 channel name held by
another account, 7 the data is not this release's, 8 its own folder cannot be found.

**`mie scan PATH`.** A file, or a folder walked recursively by the command line (links are not
followed; each non-folder entry is sent to the service, which reports links and special files as
not scanned). One line per file: the verdict (with the score) or `NOT FULLY SCANNED: reason` or
`NOT SCANNED: reason`, then the path; with `--json` one object per line, `{"path", "label",
"result", "measured"}`. Exit code: 2 if any file is MALICIOUS; else 3 if any file was not fully scanned, not
scanned or could not be asked about; else 1 if any is SUSPICIOUS; else 0 (design D-9). A usage
error of `scan` exits 3, never 2. When the service could not be asked about any file: 4, 5 or 6 as for the
other operations.

When the channel's name is held by another account (C++: `ListenStatus::HeldByOtherAccount`,
`ConnectStatus::HeldByOtherAccount`), no program treats that as "running" or as plain "not
running". Each shows this one sentence (`mie::channel::kHeldByOtherAccountMessage`):
"Another account on this computer is holding MIE's channel name. MIE's background service
cannot run, and this computer is not protected by MIE." Exit codes: `mie-service` 5, `mie` 6.

## 4. Scoring data file

`engine/data/scoring.reference.json`: the weights, families, family caps, the signature cap,
the verdict boundaries and labels, and the engine's limits, copied from the Python reference
at commit ff313e2. `engine/tools/check_scoring_data.py` compares every value with the
reference source files on every push. This is the PARITY profile's data: it reproduces the
reference, defects included, and never ships (see the design, section 7b). The stage 1
profile will be a second file with the numbered differences switched on.

## Comparison format of the parity harness

Not one of the four, but shared by the Python reference runner and the future C++ runner:
`engine/tools/parity/run_reference.py` (docstring) defines the JSON-lines format,
`engine/tools/parity/compare.py` the comparison rules (r-01's pass line for A-1).
