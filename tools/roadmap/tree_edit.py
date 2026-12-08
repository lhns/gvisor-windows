"""Targeted edits of a tech-tree nodes.yaml: set fields of existing nodes and append new ones, without re-dumping
the whole file. Usage: python tree_edit.py NODES.yaml EDITS.json
EDITS.json: {"set": {"<id>": {"state": "done", "end": "2026-12-02", "notes_append": "...", "evidence_add": [...]}},
             "add": [ {node}, ... ]}"""
import json
import re
import sys

import yaml

p, e = sys.argv[1], json.load(open(sys.argv[2], encoding='utf-8'))
s = open(p, encoding='utf-8', newline='').read().replace('\r\n', '\n')
nodes = {n['id']: n for n in yaml.safe_load(s)}


def dump(k, v):
    return '  ' + yaml.safe_dump({k: v}, width=10000, allow_unicode=True, sort_keys=False).rstrip('\n').replace('\n', '\n  ')


for i, ch in e.get('set', {}).items():
    m = re.search(r'(?m)^(- |  )id: ' + re.escape(i) + r'\n', s)
    a = s.rfind('\n- ', 0, m.start() + 2) + 1  # start of the list item holding that id (its own "- " line included)
    b = s.find('\n- ', m.end() - 1)
    b = len(s) if b < 0 else b + 1
    blk = s[a:b]
    n = nodes[i]
    if 'notes_append' in ch:
        ch['notes'] = (n.get('notes') or '') + ' ' + ch.pop('notes_append')
    if 'evidence_add' in ch:
        ch['evidence'] = list(n.get('evidence') or []) + ch.pop('evidence_add')
    for k, v in ch.items():
        pat = r'(?m)^  ' + k + r':.*(\n    .*|\n  - .*)*$'
        blk, c = re.subn(pat, lambda m: dump(k, v), blk, count=1)
        assert c, (i, k)
    s = s[:a] + blk + s[b:]
if e.get('add'):
    s = s.rstrip('\n') + '\n' + yaml.safe_dump(e['add'], sort_keys=False, allow_unicode=True, width=10000)
yaml.safe_load(s)
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('ok')
