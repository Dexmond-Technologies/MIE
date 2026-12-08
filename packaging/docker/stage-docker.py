#!/usr/bin/env python3
"""Stage stripped MIE binaries, SHA-256-verified data/, and legal notices for Docker runtime."""
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

repo = Path("/src")
build = Path("/tmp/mie-build")
stage = Path("/opt/mie")
stage.mkdir(parents=True, exist_ok=True)

for name in ("mie", "mie-service", "mie-worker"):
    src_bin = build / name
    if not src_bin.is_file():
        raise SystemExit(f"missing built binary: {src_bin}")
    dst = stage / name
    shutil.copy2(src_bin, dst)
    subprocess.run(["strip", "--strip-unneeded", str(dst)], check=True)
    os.chmod(dst, 0o755)

pins = json.loads((build / "generated" / "data_pins.json").read_text(encoding="utf-8"))
if not pins:
    raise SystemExit("data_pins.json must not be empty")

data_dir = stage / "data"
for pin in pins:
    src = (repo / pin["source"]).resolve()
    if repo not in src.parents:
        raise SystemExit(f"pin source outside repo: {src}")
    dst = data_dir / pin["path"]
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dst)
    digest = hashlib.sha256(dst.read_bytes()).hexdigest()
    if digest != pin["sha256"]:
        raise SystemExit(f"pin mismatch for {pin['path']}: {digest} != {pin['sha256']}")

for notice in ("LICENSE", "NOTICE", "THIRD-PARTY-NOTICES"):
    src = repo / notice
    if src.is_file():
        shutil.copy2(src, stage / notice)

print(f"Staged 3 binaries and {len(pins)} SHA-256-verified data files into {stage}")
