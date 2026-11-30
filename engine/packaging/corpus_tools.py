#!/usr/bin/env python3
"""The corpus-run tools of a release build: a TEST artefact, never part of a package.

Run after stage.py (same build folder, same commit). It lays out
build-pkg/corpus-tools/mie-corpus-tools-<short sha>/ with:
  - every staged file (the release programs, their libraries, data/: the pinned stage-1 data);
  - mie-worker-run and mie-parity-run, built in the SAME release-configured build folder (test
    tools: they are not staged, so no package ever holds them);
  - data-parity/: the parity profile's table, reputation list and rule files (scoring.json,
    reputation.json, rules/), for the parity BEFORE side of the first corpus step;
  - SHA256SUMS over every file, and MANIFEST.json (commit, the hashes of the two tools, of the
    stage-1 data and of the parity data);
and packs it as build-pkg/corpus-out/mie-corpus-tools-<short sha>-linux-x86_64.tar.gz plus .sha256.

The corpus runs (reviewer's §19, B-4737; COMMANDER_SEAT starts them from a recipe) use:
  BEFORE (parity): mie-worker-run --worker ./mie-worker --scoring data-parity/scoring.json
                   --reputation data-parity/reputation.json --rules data-parity/rules ...
  AFTER (stage 1): mie-worker-run --worker ./mie-worker --release-data ./data ...
Both sides go through the same confined release worker.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import sys
import tarfile
from pathlib import Path

PACKAGING_DIR = Path(__file__).resolve().parent
ENGINE_DIR = PACKAGING_DIR.parent
REPO_ROOT = ENGINE_DIR.parent


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    manifest = json.loads((REPO_ROOT / "build-pkg" / "stage-manifest.json").read_text(encoding="utf-8"))
    stage_dir = Path(manifest["stage_dir"])
    build_dir = REPO_ROOT / "build-pkg" / "engine-build"
    short = manifest["short_sha"]
    name = f"mie-corpus-tools-{short}"
    root = REPO_ROOT / "build-pkg" / "corpus-tools" / name
    if root.exists():
        shutil.rmtree(root)
    shutil.copytree(stage_dir, root, symlinks=True)

    tools = {}
    for tool in ("mie-worker-run", "mie-parity-run"):
        source = build_dir / tool
        if not source.is_file():
            print(f"corpus_tools: {source} was not built", file=sys.stderr)
            return 2
        shutil.copy2(source, root / tool)
        tools[tool] = sha256_file(root / tool)

    parity = root / "data-parity"
    (parity / "rules").mkdir(parents=True)
    shutil.copyfile(ENGINE_DIR / "data" / "scoring.reference.json", parity / "scoring.json")
    shutil.copyfile(REPO_ROOT / "data" / "reputation.json", parity / "reputation.json")
    for rule in sorted((REPO_ROOT / "rules").glob("*.yar")):
        shutil.copyfile(rule, parity / "rules" / rule.name)

    files = sorted(p for p in root.rglob("*") if p.is_file())
    sums = [f"{sha256_file(p)}  {p.relative_to(root).as_posix()}" for p in files]
    (root / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")
    record = {
        "commit": manifest["commit"],
        "version": manifest["version"],
        "tools": tools,
        "stage1_data": {pin["path"]: pin["sha256"] for pin in manifest.get("data_pins", [])},
        "parity_data": {p.relative_to(parity).as_posix(): sha256_file(p) for p in sorted(parity.rglob("*")) if p.is_file()},
        "note": "TEST artefact for the corpus runs; never part of a package",
    }
    (root / "MANIFEST.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    out_dir = REPO_ROOT / "build-pkg" / "corpus-out"  # never the package output folder
    out_dir.mkdir(parents=True, exist_ok=True)
    archive = out_dir / f"{name}-linux-x86_64.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(root, arcname=name)
    digest = sha256_file(archive)
    (out_dir / (archive.name + ".sha256")).write_text(f"{digest}  {archive.name}\n", encoding="utf-8")
    print(f"corpus tools: {archive.name} sha256={digest}; tools {json.dumps(tools, sort_keys=True)}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
