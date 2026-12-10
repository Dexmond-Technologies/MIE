# DEXMOND MIE — Malware Inspection Engine

Licensed under the Apache License 2.0 (see `LICENSE`; attributions in `NOTICE` and `THIRD-PARTY-NOTICES`).

Product and tool names in the detection rules are used only to identify what a rule detects. They are trademarks of their owners. Dexmond is not affiliated with them.

Some rules match patterns associated with dual-use security tools that are also used legitimately (e.g. in authorised penetration testing). A match is not a finding of malicious intent.

Dexmond MIE checks files and reports what it finds. It has not been tested against real malware.

## Overview

MIE is a free, open-source, on-demand local file scanner for Windows and Linux built in C++20:

- **Per-file confined worker (`mie-worker`)** — MIE scans the files and folders you ask it to scan, each file in a separate program. Optional non-recursive folder watching is **off by default** and only watches folders you explicitly configure (never quarantine or MIE's own data).
- **Per-user local background service (`mie-service`)** — Communicates strictly over a per-user local channel (Windows named pipe / Linux Unix domain socket) with no network listener, no telemetry, and no auto-updater.
- **Command-line tool (`mie`) and Qt 6 desktop window (`mie-ui`)** — Scan files and folders, view structured findings (engine version, profile, rule-set state), and move flagged files into or restore/delete them from quarantine with explicit confirmation.
- **Qt 6 LGPLv3 dynamic linking** — When the graphical window (`mie-ui`) is included, the Qt 6 libraries (`QtCore`, `QtGui`, `QtWidgets`, and the platform plugin) are shipped as separate replaceable shared library files accompanied by `LGPL-3.0.txt`, `GPL-3.0.txt`, `QT-LGPL-NOTICE.txt`, and `QT-SOURCE-OFFER.txt`.

## What MIE checks

- **Hashes & known-hash list** — MD5, SHA-1, SHA-256 against the pinned `data/reputation.json` list (which ships with the two EICAR test-file digests).
- **YARA rules** — Shipped stage-1 rule set (`engine/data/rules-stage1/`), pinned by SHA-256 at build time.
- **Windows PE analysis** — PE header, section entropy, overlay detection, suspicious import chains, and Authenticode signature verification (with an agreeing second check: `WinVerifyTrust` on Windows, OpenSSL `PKCS7_verify` against pinned roots on Linux).
- **Linux ELF static inspection** — Static ELF32/ELF64 header, program/section bounds, W^X (`RWX`) segments/sections, `PT_GNU_STACK` / `PT_GNU_RELRO`, section entropy, and known packer section indicators (enabled by default).
- **Archives** — Inspects `.zip` and `.tar` (including `.tgz` / `.tar.gz` / `.tar.bz2` / `.tar.xz`) with path-traversal checks and size/member/depth limits.
- **Quarantine** — Explicit user confirmation is required to quarantine, restore, or permanently delete a file. Stored bytes are owner-only and restored byte-identically without overwriting existing files or following symlinks/junctions.

## Limits (read before relying on it)

- **Detection of real malware has not been measured.** MIE has been tested only with the harmless EICAR test files and synthetic test samples.
- **Account boundary:** Other user accounts on this computer cannot control MIE. Programs that run under your own account can.
- **Linux scope:** Static ELF header and section inspection is enabled by default alongside Windows PE, scripts, documents, and archives; MIE does not perform dynamic execution or runtime behavioral blocking on Linux programs.
- **Opt-in folder watching only (no on-access blocking):** Folder watching is off by default and non-recursive; when enabled it only dispatches scans (never auto-quarantines, moves, or deletes). MIE does not replace your regular OS security software (for example Microsoft Defender).
- **Unopened container formats:** Archives and containers outside ZIP and TAR (including 7z, RAR, ISO, CAB, MSI, OLE/Office legacy containers, PDF, LNK, and disk images) are named and reported as `not_fully_scanned`; their contents are not unpacked.
- **Certificate revocation:**
  - Windows: online revocation of signing certificates is not checked. Windows' own list of distrusted certificates is consulted. A certificate that you have marked as distrusted for your own account only is not seen by MIE's signature check.
  - Linux: certificate revocation is not checked.
- **Unsigned Windows builds:** Windows installers are currently unsigned (`UNSIGNED`), so Windows SmartScreen will display an unrecognized-publisher warning.
- **No automatic updates:** MIE has no network client and performs no automatic updates of binaries or rules.

## Installation & opt-in autostart

- **Windows:** Per-user Inno Setup installer (`%LOCALAPPDATA%\Programs\Dexmond MIE`, no administrator elevation required). Sign-in autostart is an optional per-user task during installation. User data is stored in `%LOCALAPPDATA%\DexmondMIE` and kept by default on uninstall.
- **Linux (`.deb`):** Installs into `/opt/dexmond-mie` with `/usr/bin/mie` (and `/usr/bin/mie-ui` when UI is included). Sign-in autostart is opt-in per user via `/opt/dexmond-mie/mie-autostart --enable` (disable with `--disable`). User data lives in `~/.local/share/dexmond-mie` and is untouched by package removal or purge.
- **Linux (`.tar.gz`):** Portable archive runnable directly as a regular user without root privileges.
- **Docker (multi-stage minimal image):** Build locally with `docker build -t dexmond/mie:1.1.0 .` and scan a mounted read-only directory with `docker run --rm -v "$PWD:/scan:ro" dexmond/mie:1.1.0 scan /scan` (runs as unprivileged user `mie` with the confined per-file worker).
- **Homebrew (Linuxbrew formula template):** `packaging/homebrew/mie.rb` builds MIE `v1.1.0` with pinned YARA `4.5.1` and SHA-256-verified stage-1 rules.

## Testing with EICAR

Use the standard **EICAR** test file (a harmless string defined by EICAR for verifying scanner plumbing) to check detection and quarantine round-trip without touching real malware.
