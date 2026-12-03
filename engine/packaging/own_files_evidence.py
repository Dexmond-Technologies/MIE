"""Diagnostic only: why one of MIE's own files scores MEDIUM or above (the own-files line, §21.1).

Called by the packaging tests only when the own-files line fails. It changes no verdict: it prints, for each of
MIE's own files at MEDIUM or above,
  - every finding MIE gave it, in full (category, family, weight, floor, description);
  - the string-indicator tokens, with their offsets, found by the reference's own patterns
    (dexmond_mie/utils.py StringExtractor.PATTERNS, run over its ASCII and UTF-16LE runs of 5 or more characters;
    MIE's strings match the reference's: strings_parity, 0 differences);
  - the YARA rules that match, each with its string identifiers, offsets and matched bytes (yara-python, with the
    shipped rule files of that install; MIE's own rule engine records rule names only);
  - where each hit lies: inside an import-name entry of the import or delay-import table, or elsewhere (pefile);
  - for a PE file, MIE's own section evidence (mie-pe-analysis-probe, named by MIE_PE_ANALYSIS_PROBE): section
    names, permissions and entropy, packer, high-entropy, W+X and UPX sections, its full import list and chains.
Anything it cannot measure is printed as NOT MEASURED with the reason. If the diagnostic itself fails, it says so;
the verdict stays the own-files line's.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
import traceback
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
ASCII_RUN = re.compile(rb"[ -~]{5,}")
UTF16_RUN = re.compile(rb"(?:[ -~]\x00){5,}")
TOKEN_KEYS = ("powershell", "suspicious_api", "obfuscated_script", "b64_executable")
SHOWN = 8                    # hits shown per token class and per YARA string
MAX_BYTES = 64 * 1024 * 1024
PE_KEYS = ("section_names", "section_permissions", "section_entropy", "packer_sections", "high_entropy_sections",
           "wx_sections", "confirmed_upx_sections", "confirmed_upx_sections_without_rule", "overlay",
           "overlay_entropy", "suspicious_imports", "api_chains", "minor_api_chains", "tls_callbacks", "warnings",
           "imports", "scored_import_names")


class ImportMap:
    """Where a hit lies: inside one import's name in the import or delay-import table ("import-name entry
    DLL!Name") or "elsewhere". By pefile (explanation, not MIE's own evidence); `note` says what was read."""

    def __init__(self, data: bytes) -> None:
        self.spans: list[tuple[int, int, str]] = []
        self.note = ""
        if not data.startswith(b"MZ"):
            self.note = "imports map: not a PE file"
            return
        try:
            import pefile  # noqa: PLC0415 - optional, test-only
        except ImportError:
            self.note = "imports map: NOT MEASURED: pefile is not installed in this job"
            return
        try:
            pe = pefile.PE(data=data, fast_load=True)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                                                   pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"]])
            for attribute in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
                for entry in getattr(pe, attribute, None) or []:
                    dll = entry.dll.decode("ascii", "replace") if entry.dll else "?"
                    for imp in entry.imports:
                        offset = getattr(imp, "name_offset", None)
                        if imp.name and offset is not None:
                            name = imp.name.decode("ascii", "replace")
                            self.spans.append((offset, offset + len(imp.name), f"{dll}!{name}"))
            self.note = (f"imports map: pefile {getattr(pefile, '__version__', '?')}, {len(self.spans)} named imports "
                         f"(import and delay-import tables), by each name's file offset")
        except Exception as e:  # noqa: BLE001 - a diagnostic reports what it could not do
            self.spans = []
            self.note = f"imports map: NOT MEASURED: pefile could not read the imports ({e!r})"

    def where(self, offset: int) -> str:
        if not self.note.startswith("imports map: pefile"):
            return ""
        for start, end, name in self.spans:
            if start <= offset < end:
                return f" [import-name entry {name}]"
        return " [elsewhere]"


def too_high(line: dict) -> bool:
    """The own-files line's own test for MEDIUM or above (common_checks.own_files_line)."""
    result = line.get("result")
    if not isinstance(result, dict):
        return False
    return str(result.get("verdict") or "").startswith("MALICIOUS") or (result.get("score") or 0) >= 30


def reference_patterns() -> dict:
    utils = REPO_ROOT / "dexmond_mie" / "utils.py"
    spec = importlib.util.spec_from_file_location("mie_reference_utils", utils)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {key: module.StringExtractor.PATTERNS[key] for key in TOKEN_KEYS}


def token_hits(data: bytes, pattern: re.Pattern, imports: ImportMap) -> list[tuple[str, bool]]:
    """Each hit as (text, lies in an import-name entry)."""
    hits = []
    for run_re, encoding, width in ((ASCII_RUN, "ascii", 1), (UTF16_RUN, "utf-16le", 2)):
        for run in run_re.finditer(data):
            text = run.group().decode(encoding, errors="ignore")
            for m in pattern.finditer(text):
                offset = run.start() + m.start() * width
                context = text[max(0, m.start() - 24):m.end() + 24]
                where = imports.where(offset)
                hits.append((f"{encoding} offset {offset}: {m.group()!r} in {context!r}{where}",
                             where.startswith(" [import-name")))
    return hits


def tokens_section(data: bytes, imports: ImportMap) -> list[str]:
    try:
        patterns = reference_patterns()
    except Exception as e:  # noqa: BLE001 - a diagnostic reports what it could not do
        return [f"tokens: NOT MEASURED: the reference's patterns could not be loaded ({e!r})"]
    out = []
    for key, pattern in patterns.items():
        hits = token_hits(data, pattern, imports)
        if hits:
            in_imports = sum(1 for _, inside in hits if inside)
            out.append(f"tokens {key}: {len(hits)} hit(s), {in_imports} in import-name entries; "
                       f"first {min(len(hits), SHOWN)}:")
            out.extend(f"    {text}" for text, _ in hits[:SHOWN])
        else:
            out.append(f"tokens {key}: none")
    return out


def yara_section(data: bytes, rules_dir: Path | None, imports: ImportMap) -> list[str]:
    try:
        import yara  # noqa: PLC0415 - optional, test-only
    except ImportError:
        return ["yara: NOT MEASURED: yara-python is not installed in this job"]
    if rules_dir is None or not rules_dir.is_dir():
        return [f"yara: NOT MEASURED: no rule folder ({rules_dir})"]
    files = sorted(p for p in rules_dir.iterdir() if p.is_file() and p.suffix.lower() in (".yar", ".yara"))
    if not files:
        return [f"yara: NOT MEASURED: no .yar files in {rules_dir}"]
    out = [f"yara-python {getattr(yara, '__version__', '?')}, YARA {getattr(yara, 'YARA_VERSION', '?')}; "
           f"rules: {[p.name for p in files]} (namespace = file name without suffix)"]
    compiled = yara.compile(filepaths={p.stem: str(p) for p in files})
    matches = compiled.match(data=data)
    if not matches:
        out.append("yara: no rule matches")
    for match in matches:
        out.append(f"yara rule {match.namespace}:{match.rule} tags {list(match.tags)} meta {match.meta}")
        for s in match.strings:
            shown = ", ".join(f"offset {i.offset} {bytes(i.matched_data[:40])!r}{imports.where(i.offset)}"
                              for i in s.instances[:SHOWN])
            out.append(f"    string {s.identifier}: {len(s.instances)} hit(s): {shown}")
    return out


def pe_section(path: Path, data: bytes) -> list[str]:
    if not data.startswith(b"MZ"):
        return ["pe: not a PE file (no MZ header)"]
    probe = os.environ.get("MIE_PE_ANALYSIS_PROBE", "")
    if not probe or not Path(probe).is_file():
        return [f"pe: NOT MEASURED: mie-pe-analysis-probe not available (MIE_PE_ANALYSIS_PROBE={probe!r})"]
    work = Path(tempfile.mkdtemp(prefix="mie-own-pe-"))
    try:
        shutil.copyfile(path, work / path.name)
        done = subprocess.run([probe, str(work)], capture_output=True, text=True, timeout=300)
        lines = [json.loads(x) for x in done.stdout.splitlines() if x.strip()]
        if done.returncode != 0 or not lines:
            return [f"pe: NOT MEASURED: probe rc {done.returncode}, stderr {done.stderr[-300:]!r}"]
        line = lines[0]
        out = [f"pe (MIE's own analysis, mie-pe-analysis-probe): parsed {line.get('parsed')}"]
        out.extend(f"    {key}: {json.dumps(line[key])}" for key in PE_KEYS if key in line)
        return out
    finally:
        shutil.rmtree(work, ignore_errors=True)


def explain(scan_lines: list[dict], own_root: Path) -> str:
    """The evidence for every one of MIE's own files at MEDIUM or above. Never raises."""
    try:
        rules_dir = own_root / "data" / "rules"
        out = [f"own-files evidence (diagnostic only, the verdict is unchanged); install {own_root}"]
        for line in scan_lines:
            if not too_high(line):
                continue
            result = line["result"]
            path = Path(str(line.get("path")))
            out.append(f"--- {path}: verdict {result.get('verdict')!r} score {result.get('score')} "
                       f"state {result.get('state')!r}")
            for f in result.get("findings", []):
                out.append(f"  finding {json.dumps(f, sort_keys=True)}")
            try:
                if path.stat().st_size > MAX_BYTES:
                    out.append(f"  NOT MEASURED: larger than {MAX_BYTES} bytes")
                    continue
                data = path.read_bytes()
            except OSError as e:
                out.append(f"  NOT MEASURED: the file could not be read ({e!r})")
                continue
            imports = ImportMap(data)
            out.append(f"  {imports.note}")
            for section in (tokens_section(data, imports), yara_section(data, rules_dir, imports),
                            pe_section(path, data)):
                out.extend(f"  {x}" for x in section)
        return "\n".join(out)
    except Exception:  # noqa: BLE001 - the diagnostic must never change the verdict
        return "own-files evidence: the diagnostic itself failed (the verdict is unchanged):\n" + traceback.format_exc()
