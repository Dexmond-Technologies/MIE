#!/usr/bin/env python3
"""Rule lint of the shipped rule set (D-2, design R-2): a rule whose severity is "critical" must have
a file-type condition: it BEGINS with a top-level test that the first bytes ARE something
(`uint16(0) == 0x5A4D and ...`, or a string required at offset 0), so that
plain text can never reach the critical weight on its own.

    rules_lint.py [FOLDER]      default: engine/data/rules-stage1

Exit 0: every critical rule has one. 1: at least one does not (each printed). 2: a file could not be
read as rules. --self-test proves the lint can fail: a critical rule without such a condition must be
reported.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
DEFAULT = os.path.join(REPO, 'engine', 'data', 'rules-stage1')

RULE = re.compile(r'\brule\s+(\w+)\s*(?::[^{]*)?\{(.*?)\n\}', re.S)
SEVERITY = re.compile(r'\bseverity\s*=\s*"([^"]*)"')
CATEGORY = re.compile(r'\bcategory\s*=\s*"([^"]*)"')
# D-4 (i), the reviewer's family lint (gates file §24): every rule lands in exactly one known family.
# The engine (engine.cpp, core._add_yara_findings) puts a critical rule in critical_yara, a rule
# with category "imports" in imports, one with "packer" in the packer evidence, any other in yara
# by its severity. An unknown severity or category would fall back silently, so it is refused.
KNOWN_SEVERITIES = {'critical', 'high', 'medium', 'low'}
KNOWN_CATEGORIES = {'imports', 'packer'}
CONDITION = re.compile(r'\bcondition\s*:(.*)$', re.S)
# D2-C1 (reviewer): the condition must BEGIN with a test that the leading bytes ARE something, as a
# top-level "and": `uintN(0) == 0x...` followed by `and`, or a string required AT offset 0 (alone or
# followed by `and`). "!=" proves nothing (every text file is "not MZ"); a test under "or" can be
# bypassed.
FILE_TYPE = re.compile(r'^(?:uint(?:8|16|32)(?:be)?\s*\(\s*0\s*\)\s*==\s*0x[0-9A-Fa-f]+\s+and\b'
                       r'|\$\w+\s+at\s+0\s*(?:$|and\b))', re.S)


def top_level_or(condition):
    """True if the condition has an `or` outside parentheses: then `and` binds tighter, and the part
    after the `or` can trigger the rule without the file-type test."""
    depth = 0
    for i, c in enumerate(condition):
        if c == '(':
            depth += 1
        elif c == ')':
            depth -= 1
        elif depth == 0 and condition[i:i + 2] == 'or' and (i == 0 or not condition[i - 1].isalnum() and
                                                             condition[i - 1] != '_') \
                and (i + 2 >= len(condition) or not condition[i + 2].isalnum() and condition[i + 2] != '_'):
            return True
    return False


AT_ZERO = re.compile(r'^\$\w+\s+at\s+0\b')


def lint_text(name, text, notes=None):
    problems = []
    rules = RULE.findall(text)
    if not rules and 'rule' in text:
        return None
    for rule, body in rules:
        severity = SEVERITY.search(body)
        category = CATEGORY.search(body)
        if not severity or severity.group(1).lower() not in KNOWN_SEVERITIES:
            problems.append(f'{name}: rule {rule} has no known severity ({severity.group(1) if severity else "none"})')
        if category and category.group(1) not in KNOWN_CATEGORIES:
            problems.append(f'{name}: rule {rule} has an unknown category ({category.group(1)}): no known family')
        condition = CONDITION.search(body)
        if severity and severity.group(1).lower() == 'critical':
            text_of_condition = condition.group(1).strip() if condition else ''
            if not FILE_TYPE.match(text_of_condition) or top_level_or(text_of_condition):
                problems.append(f'{name}: rule {rule} is "critical" without a file-type condition')
            elif AT_ZERO.match(text_of_condition) and notes is not None:
                # A text file that begins with that string reaches critical: intended for EICAR only;
                # any other such rule needs the reviewer's reading (gates file §21.1).
                notes.append(f'{name}: rule {rule} reaches "critical" by a string at offset 0 (reviewer reads it)')
    return problems


def lint_folder(folder, notes=None):
    problems, unreadable = [], []
    for name in sorted(os.listdir(folder)):
        if not name.endswith(('.yar', '.yara')):
            continue
        with open(os.path.join(folder, name), encoding='utf-8') as f:
            found = lint_text(name, f.read(), notes)
        if found is None:
            unreadable.append(name)
        else:
            problems.extend(found)
    return problems, unreadable


def self_test():
    bad = 'rule T { meta: severity = "critical" strings: $a = "x" condition: $a\n}'
    good = 'rule T { meta: severity = "critical" strings: $a = "x" condition: uint16(0) == 0x5A4D and $a\n}'
    high = 'rule T { meta: severity = "high" strings: $a = "x" condition: $a\n}'
    anchored = 'rule T { meta: severity = "critical" strings: $a = "x" condition: $a at 0\n}'
    not_mz = 'rule T { meta: severity = "critical" strings: $a = "x" condition: uint16(0) != 0x5A4D and $a\n}'
    under_or = 'rule T { meta: severity = "critical" strings: $a = "x" condition: $a or uint16(0) == 0x5A4D\n}'
    at_or = 'rule T { meta: severity = "critical" strings: $a = "x" condition: $a at 0 or $a\n}'
    typo_category = 'rule T { meta: severity = "high" category = "import" strings: $a = "x" condition: $a\n}'
    no_severity = 'rule T { meta: strings: $a = "x" condition: $a\n}'
    and_then_or = 'rule T { meta: severity = "critical" strings: $a = "x" condition: uint16(0) == 0x5A4D and $a or $b\n}'
    grouped = 'rule T { meta: severity = "critical" strings: $a = "x" condition: uint16(0) == 0x5A4D and ($a or $b)\n}'
    expected = 'rule T is "critical" without a file-type condition'
    caught = all(lint_text(n, t) == [f'{n}: {expected}'] for n, t in
                 (('bad.yar', bad), ('not_mz.yar', not_mz), ('under_or.yar', under_or), ('at_or.yar', at_or),
                  ('and_then_or.yar', and_then_or)))
    clean = (lint_text('good.yar', good) == [] and lint_text('high.yar', high) == [] and
             lint_text('a.yar', anchored) == [] and lint_text('grouped.yar', grouped) == [])
    families = (lint_text('t.yar', typo_category) == ['t.yar: rule T has an unknown category (import): no known family']
                and lint_text('n.yar', no_severity) == ['n.yar: rule T has no known severity (none)'])
    print(f"{'CAUGHT' if families else 'MISSED'}  an unknown category and a missing severity (family lint)")
    caught = caught and families
    print(f"{'CAUGHT' if caught else 'MISSED'}  critical rules without a top-level == test of the leading bytes "
          f"(none; only != MZ; the test under or; `at 0` under or; a top-level or after the and)")
    print(f"{'OK    ' if clean else 'BROKEN'}  a critical rule with one, and a high rule without one, pass")
    return 0 if caught and clean else 1


def main():
    if sys.argv[1:] == ['--self-test']:
        return self_test()
    folder = sys.argv[1] if len(sys.argv) > 1 else DEFAULT
    notes = []
    problems, unreadable = lint_folder(folder, notes)
    for note in notes:
        print('NOTE  ' + note)
    for name in unreadable:
        print(f'UNREADABLE  {name}: no rule found in a file that mentions rules')
    for p in problems:
        print('FAIL  ' + p)
    if unreadable:
        return 2
    print(f"rules_lint: {folder}: {'every rule has a known severity and family; every critical rule a file-type condition' if not problems else str(len(problems)) + ' failed'}")
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
