#!/usr/bin/env python3
"""Write each section of the last complete stream.sh block that has content to
DIR/<name> (an empty section, e.g. service list before servicemanager, keeps
the previous block's answer). usage: split.py STREAM DIR"""
import os, sys
best, block, cur = {}, None, None
for line in open(sys.argv[1], errors='replace'):
    line = line.rstrip('\n')
    if line.startswith('@@@ block'):
        block, cur = {}, None
    elif line == '@@@ end' and block is not None:
        for k, v in block.items():
            if any(x.strip() for x in v):
                best[k] = v
        block = None
    elif block is not None and line.startswith('@@ '):
        cur = line[3:]; block[cur] = []
    elif block is not None and cur:
        block[cur].append(line)
os.makedirs(sys.argv[2], exist_ok=True)
for k, v in best.items():
    open(os.path.join(sys.argv[2], k), 'w').write('\n'.join(v) + '\n')
print('sections:', ', '.join(f'{k} ({len(v)} lines)' for k, v in sorted(best.items())))
