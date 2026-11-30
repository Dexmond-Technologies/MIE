#!/usr/bin/env python3
"""CI test: the rewritten Ransomware_Note_Indicators matches EXACTLY what the fix branch's rule matches
(reviewer's ruling on the D-2 self-test, gates file §21).

Usage: rules_equality_d2.py <path to mie-probe> <repository root>

The stage 1 rule writes its five phrases as regular expressions with a one-letter class
(/decr[y]pt your files/), so that MIE's own rule file never holds a phrase in one piece and does not
match the rule. This test compiles both rules with the C++ rules engine (`mie-probe rules DIR FILE`):
  A  the fix branch's rule (79561d1, rules/suspicious_behavior.yar), its text kept below
  B  the rule as it is in engine/data/rules-stage1/suspicious_behavior.yar
and scans generated text files with each: every phrase in ascii, UTF-16LE, lower, UPPER and Mixed
case, alone, in pairs and triples (the "2 of them" threshold and the anchor $r1|$r2|$r4), behind an
"MZ" header, at 64 KiB and just under, and near misses. The two must agree on every input, and both
"match" and "no match" must occur. Also checked: the rule file itself does not hold a phrase.
"""
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

PROBE, REPO = sys.argv[1], os.path.abspath(sys.argv[2])
STAGE1_FILE = os.path.join(REPO, 'engine', 'data', 'rules-stage1', 'suspicious_behavior.yar')

# The fix branch's rule (79561d1), word for word. Test data: this file is never shipped.
FIX_BRANCH_RULE = '''rule Ransomware_Note_Indicators
{
    meta:
        description = "Strings typical of ransomware ransom notes"
        severity = "high"
        author = "DEXMOND MIE"
    strings:
        $r1 = "your files have been encrypted" ascii wide nocase
        $r2 = "decrypt your files" ascii wide nocase
        $r3 = "bitcoin" ascii wide nocase
        $r4 = "pay the ransom" ascii wide nocase
        $r5 = "restore your files" ascii wide nocase
    condition:
        filesize < 64KB and uint16(0) != 0x5A4D and ($r1 or $r2 or $r4) and 2 of them
}
'''
PHRASES = ['your files have been encrypted', 'decrypt your files', 'bitcoin', 'pay the ransom', 'restore your files']


def encodings(phrase):
    mixed = ''.join(c.upper() if i % 2 else c for i, c in enumerate(phrase))
    return {'ascii': phrase.encode(), 'UPPER': phrase.upper().encode(), 'Mixed': mixed.encode(),
            'utf16': phrase.encode('utf-16-le'), 'utf16 UPPER': phrase.upper().encode('utf-16-le'),
            'utf16 Mixed': mixed.encode('utf-16-le')}


def inputs():
    cases = []
    for kind in encodings(PHRASES[0]):
        for n in (1, 2, 3):
            for combo in itertools.combinations(range(5), n):
                body = b' -- '.join(encodings(PHRASES[i])[kind] for i in combo)
                cases.append((f'{kind} {combo}', b'note: ' + body + b'\n'))
    pair = encodings(PHRASES[0])['ascii'] + b' ' + encodings(PHRASES[2])['ascii']
    cases.append(('mixed encodings', encodings(PHRASES[1])['utf16'] + b' ' + encodings(PHRASES[2])['ascii']))
    cases.append(('behind MZ', b'MZ' + pair))
    cases.append(('64 KiB exactly', pair + b' ' * (64 * 1024 - len(pair))))
    cases.append(('just under 64 KiB', pair + b' ' * (64 * 1024 - 1 - len(pair))))
    cases.append(('near miss: encrypyted', b'your files have been encrypyted, bitcoin'))
    cases.append(('near miss: no anchor', b'bitcoin and restore your files'))
    cases.append(('substring: bitcoins', b'decrypt your files with bitcoins'))
    cases.append(('the rule source itself', open(STAGE1_FILE, 'rb').read()))
    return cases


def rule_block(text, name):
    found = re.search(r'(rule\s+' + name + r'\b.*?\n\})', text, re.S)
    return found.group(1) + '\n' if found else None


def matches(rules_dir, path):
    done = subprocess.run([PROBE, 'rules', rules_dir, path], capture_output=True, text=True, timeout=120)
    out = json.loads(done.stdout)
    if out.get('rules_state') != 'ON' or out.get('scan') != 'ok':
        raise RuntimeError(f'rules not usable: {out}')
    return sorted(m['rule'] for m in out['matches'])


def main():
    failures = []
    with open(STAGE1_FILE, encoding='utf-8') as f:
        stage1_text = f.read()
    held = [p for p in PHRASES if p in stage1_text.lower()]
    print(f"{'PASS' if not held else 'FAIL'}  the stage 1 rule file holds none of the phrases in one piece {held}")
    if held:
        failures.append('phrase held')
    rewritten = rule_block(stage1_text, 'Ransomware_Note_Indicators')
    if rewritten is None:
        print('FAIL  the stage 1 file has no Ransomware_Note_Indicators')
        return 1
    tmp = tempfile.mkdtemp(prefix='mie-d2-')
    try:
        dir_a, dir_b, files = (os.path.join(tmp, x) for x in ('a', 'b', 'inputs'))
        for d in (dir_a, dir_b, files):
            os.mkdir(d)
        with open(os.path.join(dir_a, 'fix_branch.yar'), 'w', encoding='utf-8') as f:
            f.write(FIX_BRANCH_RULE)
        with open(os.path.join(dir_b, 'stage1.yar'), 'w', encoding='utf-8') as f:
            f.write(rewritten)
        seen = set()
        for index, (label, data) in enumerate(inputs()):
            path = os.path.join(files, f'{index:03d}.bin')
            with open(path, 'wb') as f:
                f.write(data)
            a, b = matches(dir_a, path), matches(dir_b, path)
            seen.add(bool(a))
            if a != b:
                failures.append(label)
                print(f'FAIL  {label}: fix branch {a}, stage 1 {b}')
        print(f"{'PASS' if seen == {True, False} else 'FAIL'}  both outcomes occur among the inputs ({sorted(seen)})")
        if seen != {True, False}:
            failures.append('one-sided inputs')

        # Also verify every other stage-1 rule rewritten with one-letter character classes matches
        # identically to its verbatim literal rule text on positive, negative and self inputs.
        cs_literal = '''rule Cobalt_Strike_Beacon
{
    meta:
        description = "Cobalt Strike beacon indicators"
        severity = "critical"
        author = "DEXMOND MIE"
    strings:
        $a = "beacon.dll" ascii wide nocase
        $b = "%s as %s\\\\%s: %d" ascii wide
        $c = "ReflectiveLoader" ascii wide
        $d = "IEX (New-Object Net.Webclient)" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and 2 of ($a, $b, $c, $d)
}
'''
        extra_checks = [
            ('malware_families.yar', 'Cobalt_Strike_Beacon', cs_literal, [
                ('cs positive ascii', b'MZ\x90\x00' + b'ReflectiveLoader and IEX (New-Object Net.Webclient)'),
                ('cs positive utf16', b'MZ\x90\x00' + 'beacon.dll '.encode('utf-16-le') + 'iex (new-object net.webclient)'.encode('utf-16-le')),
                ('cs negative no mz', b'ReflectiveLoader and IEX (New-Object Net.Webclient)'),
                ('cs negative one only', b'MZ\x90\x00ReflectiveLoader only'),
            ]),
            ('scripts_and_droppers.yar', 'JS_Obfuscated_Dropper', None, [
                ('js positive 3', b'eval(unescape(String.fromCharCode(65)))'),
                ('js positive ws', b'new ActiveXObject("WScript.Shell"); eval(x)'),
                ('js negative 2', b'eval(x); unescape(y);'),
                ('js negative case', b'EVAL(UNESCAPE(FROMCHARCODE))'),
            ]),
            ('scripts_and_droppers.yar', 'VBS_Macro_Downloader', None, [
                ('vbs positive', b'Set o = createobject("MSXML2.XMLHTTP")'),
                ('vbs positive 2', b'adodb.stream and WinHttp.WinHttpRequest'),
                ('vbs negative 1', b'CreateObject("Scripting.FileSystemObject")'),
            ]),
            ('scripts_and_droppers.yar', 'Office_Macro_AutoExec', None, [
                ('macro positive', b'Sub AutoOpen()\n Shell("calc")\nEnd Sub'),
                ('macro positive 2', b'Workbook_Open and Auto_Close'),
                ('macro negative 1', b'Document_Open only'),
            ]),
            ('scripts_and_droppers.yar', 'Suspicious_Batch_Commands', None, [
                ('batch positive', b'VSSADMIN DELETE SHADOWS /all & bcdedit /set recoveryenabled no'),
                ('batch positive 2', b'reg add HKCU\\Run & schtasks /create /tn x'),
                ('batch negative 1', b'netsh firewall show state'),
            ]),
            ('suspicious_behavior.yar', 'PowerShell_Encoded_Command', '''rule PowerShell_Encoded_Command
{
    meta:
        description = "PowerShell with encoded/hidden command indicators"
        severity = "high"
        author = "DEXMOND MIE"
    strings:
        $ps1 = "powershell" ascii wide nocase
        $ps2 = "pwsh" ascii wide nocase
        $enc1 = "-encodedcommand" ascii wide nocase
        $enc2 = "-enc " ascii wide nocase
        $enc3 = "/enc " ascii wide nocase
        $hidden1 = "-windowstyle hidden" ascii wide nocase
        $hidden2 = "-w hidden" ascii wide nocase
        $bypass1 = "-executionpolicy bypass" ascii wide nocase
        $bypass2 = "-ep bypass" ascii wide nocase
    condition:
        any of ($ps*) and any of ($enc*, $hidden*, $bypass*)
}
''', [
                ('ps positive enc', b'PowerShell -EncodedCommand SQBFAFgA'),
                ('ps positive hidden', b'powershell.exe -WindowStyle Hidden -ExecutionPolicy Bypass'),
                ('ps positive short', b'pwsh /enc ZQBjAGgAbwA='),
                ('ps positive utf16', 'pwsh -w hidden -ep bypass'.encode('utf-16-le')),
                ('ps negative plain', b'powershell Get-Date'),
                ('ps negative no ps', b'cmd -encodedcommand AAAA'),
            ]),
        ]
        for fname, rname, literal_override, rcases in extra_checks:
            ref_path = os.path.join(REPO, 'rules', fname)
            s1_path = os.path.join(REPO, 'engine', 'data', 'rules-stage1', fname)
            if literal_override is not None:
                ref_block = literal_override
            else:
                with open(ref_path, encoding='utf-8') as f:
                    ref_block = rule_block(f.read(), rname)
            with open(s1_path, encoding='utf-8') as f:
                s1_raw = f.read()
            s1_block = rule_block(s1_raw, rname)
            if not ref_block or not s1_block:
                failures.append(f'{fname}:{rname} missing')
                continue
            rdir_a = os.path.join(tmp, f'a_{rname}')
            rdir_b = os.path.join(tmp, f'b_{rname}')
            os.mkdir(rdir_a)
            os.mkdir(rdir_b)
            with open(os.path.join(rdir_a, 'ref.yar'), 'w', encoding='utf-8') as f:
                f.write(ref_block)
            with open(os.path.join(rdir_b, 's1.yar'), 'w', encoding='utf-8') as f:
                f.write(s1_block)
            rseen = set()
            for ridx, (rlabel, rdata) in enumerate(rcases + [(f'{rname} stage1 self', s1_raw.encode('utf-8'))]):
                rpath = os.path.join(files, f'{rname}_{ridx:02d}.bin')
                with open(rpath, 'wb') as f:
                    f.write(rdata)
                ra, rb = matches(rdir_a, rpath), matches(rdir_b, rpath)
                rseen.add(bool(rb))
                if ra != rb:
                    failures.append(f'{rname}:{rlabel}')
                    print(f'FAIL  {rname} {rlabel}: ref {ra}, stage 1 {rb}')
                if rlabel.endswith('stage1 self') and rb:
                    failures.append(f'{rname}:self_match')
                    print(f'FAIL  {rname} self-matched its own stage-1 rule file: {rb}')
            ok_pair = rseen == {True, False}
            print(f"{'PASS' if ok_pair else 'FAIL'}  {rname}: equivalent on {len(rcases)} cases + self-file (outcomes={sorted(rseen)})")
            if not ok_pair:
                failures.append(f'{rname}:one-sided')
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f'rules_equality_d2: {len(failures)} failed')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
