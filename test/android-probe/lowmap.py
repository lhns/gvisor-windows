#!/usr/bin/env python3
# collect ARM ROUND DIR : (root, host side) read /proc/PID/maps of every process in the container "rd",
#   keep mappings with start < 2 GiB (end clipped), write DIR/low.json and DIR/anon-names.txt.
# sum OUTDIR : print per-arm envelopes over all rounds.
import sys, os, json, subprocess, re, glob
LIM = 0x80000000
CAND = (0x7DBE0000, 0x7FFE0000)

def kind(name):
    if re.search(r'boot[^/]*\.(art|oat|vdex)$', name) or re.search(r'/boot[^/]*\.(art|oat|vdex)', name): return 'bootimage'
    if name.startswith('[anon:dalvik-'): return 'art-space'
    if name.startswith('[anon:'): return 'anon-named'
    if name in ('', '(anon)'): return 'anon'
    if name.startswith('['): return 'special'
    if name.startswith('/memfd:') or name.startswith('/dev/ashmem') or name.startswith('/dev/'): return 'memfd/dev'
    return 'file'

def collect(arm, rnd, d):
    init = int(subprocess.run(['docker', 'inspect', '-f', '{{.State.Pid}}', 'rd'], capture_output=True, text=True).stdout.strip() or 0)
    ppid, comm = {}, {}
    for p in os.listdir('/proc'):
        if not p.isdigit(): continue
        try:
            st = open(f'/proc/{p}/stat').read()
            ppid[int(p)] = int(st[st.rindex(')') + 2:].split()[1]); comm[int(p)] = st[st.index('(') + 1:st.rindex(')')]
        except Exception: pass
    desc = {init}; ch = True
    while ch:
        ch = False
        for p, q in ppid.items():
            if q in desc and p not in desc: desc.add(p); ch = True
    rows, anon = [], set()
    for pid in sorted(desc):
        try: lines = open(f'/proc/{pid}/maps').read().splitlines()
        except Exception: continue
        for m in lines:
            f = m.split(None, 5)
            a, b = (int(x, 16) for x in f[0].split('-'))
            name = f[5].strip() if len(f) > 5 else '(anon)'
            name = re.sub(r' \(deleted\)$', '', name)
            if name.startswith('[anon:dalvik-') or 'space' in name: anon.add(name)
            if a >= LIM: continue
            rows.append([pid, comm.get(pid, '?'), a, min(b, LIM), f[1], name, b > LIM])
    json.dump({'arm': arm, 'round': rnd, 'procs': len(desc), 'rows': rows}, open(f'{d}/low.json', 'w'))
    open(f'{d}/anon-names.txt', 'w').write('\n'.join(sorted(anon)) + '\n')
    print(f'{arm} round {rnd}: {len(desc)} processes, {len(rows)} low mappings')

def sz(n): return f'{n/1048576:.2f}M' if n >= 1048576 else f'{n/1024:.0f}K'

def summ(out):
    for arm in ('cmc', 'cc'):
        rounds = []
        for f in sorted(glob.glob(f'{out}/{arm}-*/low.json')): rounds.append(json.load(open(f)))
        print(f'\n## arm {arm}: {len(rounds)} rounds ({[r["round"] for r in rounds]})')
        for r in rounds:
            d = f'{out}/{arm}-{r["round"]}'
            print(f'\n### {arm} round {r["round"]}: {r["procs"]} processes')
            print('props:', ' '.join(open(f'{d}/props.txt').read().split()))
            print('app2:', open(f'{d}/app2.txt').read().strip())
            print('logcat gc lines (first 6):'); print('\n'.join('  ' + x[:200] for x in open(f'{d}/logcat-gc.txt').read().splitlines()[:6]) or '  (none)')
            names = open(f'{d}/anon-names.txt').read().split('\n')
            print('ART space-like names (all addresses):', ', '.join(sorted(set(n for n in names if n))) or '(none)')
            rows = r['rows']
            print(f'boot image ranges round {r["round"]} (any process, min..max):')
            bi = {}
            for pid, c, a, b, pr, n, cl in rows:
                if kind(n) == 'bootimage': e = bi.setdefault(n, [a, b]); e[0] = min(e[0], a); e[1] = max(e[1], b)
            for n, (a, b) in sorted(bi.items(), key=lambda x: x[1][0]): print(f'  {a:#010x}-{b:#010x} {sz(b-a):>8} {n}')
            if not bi: print('  (none below 2 GiB)')
            hi = max(rows, key=lambda x: x[3]) if rows else None
            print(f'round {r["round"]} highest end below 0x80000000: {hi[3]:#x} ({hi[1]} pid {hi[0]} {hi[5]})' if hi else 'no rows')
            hits = [x for x in rows if x[2] < CAND[1] and x[3] > CAND[0]]
            print(f'round {r["round"]} mappings intersecting [{CAND[0]:#x},{CAND[1]:#x}): {len(hits)}')
            for x in hits[:20]: print(f'  pid {x[0]} {x[1]} {x[2]:#x}-{x[3]:#x} {x[4]} {x[5]}')
        # union envelope per name
        env = {}
        for r in rounds:
            for pid, c, a, b, pr, n, cl in r['rows']:
                n2 = n
                e = env.setdefault(n2, {'min': a, 'max': b, 'procs': set(), 'rounds': set(), 'perms': set(), 'sum': 0})
                e['min'] = min(e['min'], a); e['max'] = max(e['max'], b); e['procs'].add((r['round'], pid)); e['rounds'].add(r['round']); e['perms'].add(pr); e['sum'] += b - a
        print(f'\n### {arm} ENVELOPE over all rounds, per name, sorted by address (name, min start, max end, size, #proc-instances, perms, kind)')
        for n, e in sorted(env.items(), key=lambda x: x[1]['min']):
            print(f'{e["min"]:#010x}-{e["max"]:#010x} {sz(e["max"]-e["min"]):>8} procs={len(e["procs"]):<4} {",".join(sorted(e["perms"])):<14} [{kind(n)}] {n}')
        allrows = [x for r in rounds for x in r['rows']]
        if allrows:
            hi = max(allrows, key=lambda x: x[3])
            print(f'\n{arm} HIGHEST END below 0x80000000 over all rounds: {hi[3]:#x} ({hi[1]} pid {hi[0]} {hi[4]} {hi[5]})')
            hits = [x for x in allrows if x[2] < CAND[1] and x[3] > CAND[0]]
            print(f'{arm} ANYTHING intersecting [{CAND[0]:#x},{CAND[1]:#x}) : {"YES, " + str(len(hits)) if hits else "NO"}')
            for x in hits[:30]: print(f'  pid {x[0]} {x[1]} {x[2]:#x}-{x[3]:#x} {x[4]} {x[5]}')
            print(f'\n{arm} per-kind envelope:')
            kk = {}
            for pid, c, a, b, pr, n, cl in allrows:
                e = kk.setdefault(kind(n), [a, b]); e[0] = min(e[0], a); e[1] = max(e[1], b)
            for k, (a, b) in sorted(kk.items(), key=lambda x: x[1][0]): print(f'  {k:<12} {a:#010x}-{b:#010x}')
            print(f'\n{arm} MAP_32BIT-range users: mappings in [0x40000000,0x80000000) by name (min start, max end, procs)')
            u = {}
            for pid, c, a, b, pr, n, cl in allrows:
                if b > 0x40000000 and a < 0x80000000:
                    e = u.setdefault((c if kind(n) in ('anon',) else '', n), [a, b, set()]); e[0] = min(e[0], a); e[1] = max(e[1], b); e[2].add(pid)
            for (c, n), (a, b, ps) in sorted(u.items(), key=lambda x: x[1][0]): print(f'  {a:#010x}-{b:#010x} procs={len(ps):<3} {n}{" (comm "+c+")" if c else ""}')

if sys.argv[1] == 'collect': collect(sys.argv[2], sys.argv[3], sys.argv[4])
else: summ(sys.argv[2])
