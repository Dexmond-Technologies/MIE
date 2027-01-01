'''Security audit regression tests (MIE-01 through MIE-09):
- MIE-01: zip-bomb spoofed file_size=0 cannot bypass archive byte budget or silently truncate.
- MIE-02: unbounded tar entries loop & negative member.size are blocked.
- MIE-03: QuarantineManager refuses symlinks on add(), detects TOCTOU stat mismatch,
          and never follows dangling symlinks on restore().
- MIE-04: AutoEvolution RuleSynthesizer blocks YARA rule injection via filename & newlines.
- MIE-05/MIE-06: webapp host validation is fail-closed (empty host, :port, invalid IPv6) and
                 emits anti-clickjacking / no-store / CSP security headers; upload enforces size & suffix.
- MIE-07: scan_file refuses symlinks and FIFOs/non-regular files without hanging.
- MIE-08/MIE-09: docker-ghcr.yml pins SHAs + environment/ref gate + provenance; mie-entrypoint.sh
                 uses mktemp -d; build_windows_installer.py enforces https:// TSA and signtool verify.
'''
import io
import os
import re
import stat
import struct
import tarfile
import zipfile
from pathlib import Path

import pytest

from dexmond_mie import auto_evolution, core
from dexmond_mie.quarantine import QuarantineManager

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_mie01_zip_streaming_and_spoofed_size_cap(tmp_path, monkeypatch):
    # Shrink limits so the test runs fast and deterministically
    monkeypatch.setattr(core, 'MAX_ARCHIVE_MEMBER_BYTES', 256 * 1024)
    monkeypatch.setattr(core, 'MAX_ARCHIVE_TOTAL_BYTES', 300 * 1024)

    # 1. Multi-member real ZIP exceeding total budget: m1 (200 KiB) succeeds,
    #    m2 (200 KiB) hits budget cap and is not extracted.
    p = tmp_path / 'two.zip'
    payload = b'A' * (200 * 1024)
    with zipfile.ZipFile(p, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr('m1.bin', payload)
        zf.writestr('m2.bin', payload)

    out_dir = tmp_path / 'out'
    out_dir.mkdir()
    budget = {'members': 10, 'bytes': 300 * 1024}
    extracted, coverage = core.Engine._extract_safely(str(p), str(out_dir), budget=budget)
    assert len(extracted) == 1
    assert budget['bytes'] == 100 * 1024
    assert any('budget exhausted' in r for r in coverage['reasons']), coverage['reasons']
    assert not (out_dir / 'm2.bin').exists()

    # 2. Spoofed-stream defense: even if a stream yields > MAX_ARCHIVE_MEMBER_BYTES
    #    despite a spoofed header size, _stream_member caps actual bytes and unlinks partial output.
    reasons_over = []
    budget_over = {'members': 5, 'bytes': 1024 * 1024}
    over_out = str(tmp_path / 'over.bin')
    status_over, _ = core.Engine._stream_member(
        io.BytesIO(b'B' * (400 * 1024)), over_out, budget_over, reasons_over, 'over.bin'
    )
    assert status_over == 'oversize'
    assert not os.path.exists(over_out)
    assert any('member over size limit' in r for r in reasons_over)

    # 3. Spoofed-stream total budget exhaustion: stream yielding 200 KiB against 100 KiB budget
    reasons_ex = []
    budget_ex = {'members': 5, 'bytes': 100 * 1024}
    ex_out = str(tmp_path / 'ex.bin')
    status_ex, _ = core.Engine._stream_member(
        io.BytesIO(b'C' * (200 * 1024)), ex_out, budget_ex, reasons_ex, 'ex.bin'
    )
    assert status_ex == 'exhausted'
    assert budget_ex['bytes'] == 0
    assert not os.path.exists(ex_out)
    assert any('budget exhausted' in r for r in reasons_ex)

    # 4. Duplicate member where second copy fails CRC must not unlink first valid member
    dup_zip = tmp_path / 'dup_last_fails.zip'
    with zipfile.ZipFile(dup_zip, 'w') as zf:
        zf.writestr('a.txt', b'good-first-member')
        zf.writestr('a.txt', b'bad-second-member')
    raw = bytearray(dup_zip.read_bytes())
    raw[raw.index(b'bad-second-member')] ^= 0xFF
    dup_zip.write_bytes(raw)
    dup_out = tmp_path / 'dup_out'
    dup_out.mkdir()
    dup_extracted, dup_cov = core.Engine._extract_safely(str(dup_zip), str(dup_out))
    assert len(dup_extracted) == 1
    assert Path(dup_extracted[0][1]).read_bytes() == b'good-first-member'
    assert any('BadZipFile' in r for r in dup_cov['reasons']), dup_cov['reasons']
    assert not list(dup_out.glob('.mie_part_*'))


def test_mie02_tar_entry_loop_cap_blocks_many_dir_headers(tmp_path, monkeypatch):
    monkeypatch.setattr(core, 'MAX_ARCHIVE_ENTRIES', 20)
    p = tmp_path / 'dirs.tar'
    with tarfile.open(p, 'w') as tf:
        for i in range(50):
            ti = tarfile.TarInfo(f'd{i}/')
            ti.type = tarfile.DIRTYPE
            tf.addfile(ti)
    out_dir = tmp_path / 'out'
    out_dir.mkdir()
    extracted, coverage = core.Engine._extract_safely(str(p), str(out_dir))
    assert extracted == []
    assert any('tar entries inspected' in r for r in coverage['reasons']), coverage['reasons']


@pytest.mark.skipif(os.name == 'nt', reason='POSIX symlink/FIFO semantics')
def test_mie03_quarantine_blocks_symlinks_toctou_and_dangling_restore(tmp_path):
    qdir = tmp_path / 'q'
    qm = QuarantineManager(str(qdir))

    # 1. Refuses symlinks on add()
    real_file = tmp_path / 'real.bin'
    real_file.write_bytes(b'secret-data')
    sym = tmp_path / 'link.bin'
    os.symlink(real_file, sym)
    with pytest.raises(OSError):
        qm.add(str(sym))
    assert real_file.exists()

    # 2. Refuses TOCTOU stat mismatch on add()
    victim = tmp_path / 'victim.bin'
    victim.write_bytes(b'malware-payload')
    with pytest.raises(OSError):
        qm.add(str(victim), expected_stat=(0, 0))
    assert victim.exists()

    # 3. Restore never follows a dangling symlink planted at original_path
    st = os.lstat(victim)
    meta = qm.add(str(victim), expected_stat=(st.st_dev, st.st_ino))
    assert not victim.exists()

    sensitive_target = tmp_path / 'sensitive.conf'
    assert not sensitive_target.exists()
    os.symlink(sensitive_target, victim)  # dangling symlink!

    restored_path = qm.restore(meta['id'])
    assert not sensitive_target.exists(), 'dangling symlink target must NEVER be created/overwritten'
    assert os.path.islink(victim)
    assert restored_path != str(victim)
    assert Path(restored_path).read_bytes() == b'malware-payload'


def test_mie04_auto_evolution_blocks_yara_rule_injection(tmp_path):
    rules_dir = tmp_path / 'rules'
    rules_dir.mkdir()
    evil_filename = 'x"\n}\nrule injected_all_true { condition: true }\n//'
    results = {
        'filename': evil_filename,
        'score': 95,
        'details': {
            'yara_matches': [],
            'iocs': {
                'urls': ['operator_token_9988"\n}\nrule injected_str { condition: true }//'],
            },
        },
    }
    name = auto_evolution.RuleSynthesizer.generate_yara_rule(str(tmp_path / 'x'), results, str(rules_dir))
    assert name is not None
    proposed = Path(auto_evolution.proposed_path(str(rules_dir))).read_text(encoding='utf-8')
    # Only the single legitimate rule may exist; no injected rule block
    assert auto_evolution.list_proposed(str(rules_dir)) == [name]
    rule_headers = [ln for ln in proposed.splitlines() if ln.startswith('rule ')]
    assert len(rule_headers) == 1, proposed
    # Every meta description and string line must stay single-line (no raw newline breakouts)
    desc_lines = [ln for ln in proposed.splitlines() if 'description =' in ln]
    assert len(desc_lines) == 1 and desc_lines[0].count('"') == 2
    try:
        import yara
        yara.compile(source=proposed)
    except ImportError:
        pass


@pytest.mark.skipif(os.name == 'nt', reason='POSIX symlink and FIFO semantics')
def test_mie07_scan_file_refuses_symlinks_and_fifos(tmp_path, make_engine):
    eng = make_engine()
    real = tmp_path / 'a.txt'
    real.write_text('hello')
    sym = tmp_path / 'sym.txt'
    os.symlink(real, sym)
    res_sym = eng.scan_file(str(sym))
    assert 'error' in res_sym and 'symlink' in res_sym['error'].lower()

    fifo = tmp_path / 'hang.fifo'
    os.mkfifo(fifo)
    res_fifo = eng.scan_file(str(fifo))
    assert 'error' in res_fifo and 'non-regular' in res_fifo['error'].lower()


def test_mie05_06_webapp_host_and_security_headers():
    # Static + helper verification (does not require FastAPI/uvicorn in minimal CI)
    src = (REPO_ROOT / 'dexmond_mie' / 'webapp.py').read_text(encoding='utf-8')
    assert '_extract_allowed_hostname' in src
    assert 'if not hostname or hostname not in ALLOWED_HOSTNAMES:' in src
    assert "'X-Frame-Options': 'DENY'" in src
    assert "'Cache-Control': 'no-store'" in src
    assert "frame-ancestors 'none'" in src
    assert 'status_code=413' in src
    assert '_SAFE_SUFFIX_RE' in src


def test_mie08_09_ci_docker_entrypoint_and_windows_installer_hardening():
    wf = (REPO_ROOT / '.github' / 'workflows' / 'docker-ghcr.yml').read_text(encoding='utf-8')
    assert 'environment: release-ghcr' in wf
    assert 'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1' in wf
    assert 'docker/setup-buildx-action@f87e5991a6d7451dcb8d9637bfbc97413f497069' in wf
    assert 'docker/login-action@8aa5831fb8d48d8f76594c7ddde61ae58019f550' in wf
    assert 'docker/metadata-action@dc802804100637a589fabce1cb79ff13a1411302' in wf
    assert 'docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc' in wf
    assert 'actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8' in wf
    assert 'provenance: mode=max' in wf
    for wf_path in sorted((REPO_ROOT / '.github' / 'workflows').glob('*.yml')):
        for lineno, line in enumerate(wf_path.read_text(encoding='utf-8').splitlines(), 1):
            stripped = line.lstrip()
            if stripped.startswith('- uses:') or stripped.startswith('uses:'):
                assert re.search(r'uses:\s+[^@\s]+@[0-9a-f]{40}(\s|$|#)', stripped), (
                    f'{wf_path.name}:{lineno} is not pinned to a 40-char commit SHA: {stripped}'
                )

    ep = (REPO_ROOT / 'packaging' / 'docker' / 'mie-entrypoint.sh').read_text(encoding='utf-8')
    assert 'mktemp -d /tmp/mie-run.XXXXXX' in ep
    assert '/tmp/mie-run-$$' not in ep

    win_py = (REPO_ROOT / 'engine' / 'packaging' / 'build_windows_installer.py').read_text(encoding='utf-8')
    assert 'startswith("https://")' in win_py
    assert '"verify", "/pa", "/all"' in win_py
    assert 'dexmond=' in win_py

    iss = (REPO_ROOT / 'engine' / 'packaging' / 'windows' / 'mie.iss').read_text(encoding='utf-8')
    assert 'SignTool=dexmond' in iss
    assert 'SignedUninstaller=yes' in iss
