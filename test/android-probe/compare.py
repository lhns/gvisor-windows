#!/usr/bin/env python3
"""Native vs runsc: actions init processed natively that the runsc boot never
reached, services running natively and not under runsc, and the checks.
usage: compare.py NATIVE_DIR PROBE_DIR (each with summary.txt and inside/*.txt)"""
import os, re, sys


def actions(d):
    try:
        for line in open(os.path.join(d, 'summary.txt'), errors='replace'):
            if line.startswith('init actions processed, in order: '):
                return [a for a in line.split(': ', 1)[1].strip().split('; ') if a]
    except OSError:
        pass
    return []


def running(d):
    try:
        t = open(os.path.join(d, 'inside', 'getprop.txt'), errors='replace').read()
    except OSError:
        return {}
    return dict(re.findall(r'\[init\.svc\.([^\]]+)\]: \[([^\]]*)\]', t))


def check(d, name):
    try:
        return open(os.path.join(d, 'inside', name + '.txt'), errors='replace').read().strip()
    except OSError:
        return '(none)'


n, p = sys.argv[1], sys.argv[2]
na, pa = actions(n), actions(p)
missing = [a for a in na if a not in set(pa)]
print(f'native actions {len(na)}, runsc actions {len(pa)}; first native action runsc did not reach: '
      f'{missing[0] if missing else "-"}')
print('native actions runsc did not reach: ' + '; '.join(missing[:80]))
nr, pr = running(n), running(p)
print('\nservices running natively, not under runsc: ' +
      ', '.join(f'{s}({pr.get(s, "absent")})' for s in sorted(nr) if nr[s] == 'running' and pr.get(s) != 'running'))
print('services running under runsc, not natively: ' +
      ', '.join(s for s in sorted(pr) if pr[s] == 'running' and nr.get(s) != 'running'))
for c in ('checks',):
    print(f'\n== {c} native\n{check(n, c)}\n== {c} runsc\n{check(p, c)}')
