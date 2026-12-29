# usage: jitab_sum.py results.txt ; median and range per arm/metric over rounds.
import sys, statistics as st, collections
d = collections.defaultdict(list); order = []
for l in open(sys.argv[1]):
    p = l.split(None, 3)
    if len(p) < 4: continue
    arm, rnd, m, v = p[0], p[1], p[2], p[3].strip()
    if m not in order: order.append(m)
    d[(m, arm)].append(v)
print(f'| metric | jit median [min-max] (n) | nojit median [min-max] (n) |\n|---|---|---|')
for m in order:
    cells = []
    for arm in ('jit', 'nojit'):
        vs = d[(m, arm)]
        try:
            f = [float(x) for x in vs]; cells.append(f'{st.median(f):g} [{min(f):g}-{max(f):g}] ({len(f)}) all={vs}')
        except ValueError: cells.append(' '.join(vs))
    print(f'| {m} | {cells[0]} | {cells[1]} |')
