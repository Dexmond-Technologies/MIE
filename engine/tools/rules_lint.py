#!/usr/bin/env python3
"""Rule lint of the shipped rule set (D-2, design R-2): a rule whose severity is "critical" must have
a file-type condition (a test of the file's first bytes, such as uint16(0) == 0x5A4D, or a string
required at offset 0), so that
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
CONDITION = re.compile(r'\bcondition\s*:(.*)$', re.S)
# A test of the file's own leading bytes: uint8/16/32(0) (also the be variants) compared with a value,
# or a string required AT offset 0 (the EICAR rule's form).
FILE_TYPE = re.compile(r'\buint(?:8|16|32)(?:be)?\s*\(\s*0\s*\)\s*(?:==|!=)\s*0x[0-9A-Fa-f]+|\$\w+\s+at\s+0\b')


def lint_text(name, text):
    problems = []
    rules = RULE.findall(text)
    if not rules and 'rule' in text:
        return None
    for rule, body in rules:
        severity = SEVERITY.search(body)
        condition = CONDITION.search(body)
        if severity and severity.group(1).lower() == 'critical':
            if not condition or not FILE_TYPE.search(condition.group(1)):
                problems.append(f'{name}: rule {rule} is "critical" without a file-type condition')
    return problems


def lint_folder(folder):
    problems, unreadable = [], []
    for name in sorted(os.listdir(folder)):
        if not name.endswith(('.yar', '.yara')):
            continue
        with open(os.path.join(folder, name), encoding='utf-8') as f:
            found = lint_text(name, f.read())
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
    caught = lint_text('bad.yar', bad) == ['bad.yar: rule T is "critical" without a file-type condition']
    clean = lint_text('good.yar', good) == [] and lint_text('high.yar', high) == [] and lint_text('a.yar', anchored) == []
    print(f"{'CAUGHT' if caught else 'MISSED'}  a critical rule without a file-type condition")
    print(f"{'OK    ' if clean else 'BROKEN'}  a critical rule with one, and a high rule without one, pass")
    return 0 if caught and clean else 1


def main():
    if sys.argv[1:] == ['--self-test']:
        return self_test()
    folder = sys.argv[1] if len(sys.argv) > 1 else DEFAULT
    problems, unreadable = lint_folder(folder)
    for name in unreadable:
        print(f'UNREADABLE  {name}: no rule found in a file that mentions rules')
    for p in problems:
        print('FAIL  ' + p)
    if unreadable:
        return 2
    print(f"rules_lint: {folder}: {'every critical rule has a file-type condition' if not problems else str(len(problems)) + ' failed'}")
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
