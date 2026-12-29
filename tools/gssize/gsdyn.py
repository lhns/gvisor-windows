#!/usr/bin/env python3
# Per-process %gs sizing in a booted redroid (host side, as root).
# usage: gsdyn.py LABEL OUTDIR GSSIZE TMPDIR
# Reads /proc/<hostpid>/maps of the container's processes, runs gssize over the
# x86-64 ELF files they map executable, adds up per process, compares the
# addresses of the files across zygote64's children, and counts %gs
# instructions in the executable JIT mappings (through /proc/<pid>/mem).
import collections, gzip, json, os, re, subprocess, sys, time
import capstone
from capstone import x86_const as X

label, out, gssize, tmp = sys.argv[1:5]
os.makedirs(out, exist_ok=True); os.makedirs(tmp, exist_ok=True)
T = time.time()
MIB = 1 << 20
VEN_BUDGET = 28.75 * MIB
PIN4, PIN5 = 1632, 8160 + 32


def procs():
    res = {}
    for d in os.listdir('/proc'):
        if not d.isdigit():
            continue
        try:
            st = open('/proc/%s/status' % d).read()
            ns = re.search(r'^NSpid:\s+(.*)$', st, re.M).group(1).split()
            if len(ns) < 2:
                continue
            name = open('/proc/%s/cmdline' % d, 'rb').read().split(b'\0')[0].decode(errors='replace')
            if not name:
                name = re.search(r'^Name:\s+(.*)$', st, re.M).group(1)
            res[int(d)] = dict(pid=int(d), cpid=int(ns[-1]), ppid=int(re.search(r'^PPid:\s+(\d+)', st, re.M).group(1)), name=name)
        except Exception:
            pass
    return res


def maps(pid):
    res = []
    try:
        for l in open('/proc/%d/maps' % pid, errors='replace'):
            p = l.rstrip('\n').split(None, 5)
            if len(p) < 5:
                continue
            a, b = p[0].split('-')
            res.append(dict(start=int(a, 16), end=int(b, 16), perms=p[1], off=int(p[2], 16), path=p[5] if len(p) > 5 else ''))
    except Exception:
        pass
    return res


def exec_files(pid, ms):
    # path -> sorted starts of its executable mappings
    d = collections.defaultdict(list)
    for m in ms:
        p = m['path'].replace(' (deleted)', '')
        if 'x' in m['perms'] and p.startswith('/') and not p.startswith(('/memfd:', '/dev/')):
            d[p].append(m['start'])
    return {p: tuple(sorted(v)) for p, v in d.items()}


def is_x86_elf(pid, path):
    try:
        with open('/proc/%d/root%s' % (pid, path), 'rb') as f:
            h = f.read(20)
        return h[:4] == b'\x7fELF' and h[18:20] == b'\x3e\x00'
    except Exception:
        return False


P = procs()
zy = next((p for p in P.values() if p['name'].startswith('zygote64')), None)
kids = [p for p in P.values() if zy and p['ppid'] == zy['pid']]
byname = {p['name']: p for p in kids}
info = {}
for p in ([zy] if zy else []) + kids:
    ms = maps(p['pid'])
    info[p['pid']] = dict(p, maps=ms, files=exec_files(p['pid'], ms))
chosen = []
if zy:
    chosen.append(zy['pid'])
for n in ('system_server', 'com.android.settings'):
    if n in byname:
        chosen.append(byname[n]['pid'])
others = sorted([p for p in kids if p['pid'] not in chosen and 'webview' not in p['name']], key=lambda p: -len(info[p['pid']]['files']))
if others:
    chosen.append(others[0]['pid'])
for pid in chosen:
    with gzip.open(os.path.join(out, 'maps-%s-%s.gz' % (label, info[pid]['name'].replace('/', '_'))), 'wt') as f:
        for m in info[pid]['maps']:
            f.write('%x-%x %s %x %s\n' % (m['start'], m['end'], m['perms'], m['off'], m['path']))

# ---- gssize over the executable ELF files ----
cache_path = os.path.join(tmp, 'gssize-cache.json')
cache = json.load(open(cache_path)) if os.path.exists(cache_path) else {}
need = {}
for pid, pi in info.items():
    for path in pi['files']:
        if path not in cache and path not in need and is_x86_elf(pid, path):
            need[path] = '/proc/%d/root%s' % (pid, path)
if need:
    paths = sorted(need)
    jf = os.path.join(tmp, 'gssize-%s.json' % label)
    r = subprocess.run([gssize, '-json', jf, '-shapes', '12'] + [need[p] for p in paths], capture_output=True, text=True)
    open(os.path.join(out, 'gssize-%s.txt' % label), 'w').write(r.stdout + '\n--- stderr\n' + r.stderr[-4000:])
    rows = json.load(open(jf)) if os.path.exists(jf) else []
    for row in rows:
        for p in paths:
            if need[p] == row['File']:
                row['File'] = p
                cache[p] = row
                break
    for p in paths:
        cache.setdefault(p, None)
    json.dump(cache, open(cache_path, 'w'))

KEYS = ['Text', 'TextPages', 'Pages65', 'SitePages', 'Sites', 'Bad', 'CallJmp', 'VenNear', 'VenFar', 'FarPin4', 'FarPin5', 'NearPin4', 'NearPin5']


def total(files):
    t = collections.Counter()
    for p in files:
        c = cache.get(p)
        if not c:
            continue
        t['files'] += 1
        if p.endswith(('.oat', '.odex')) or '/oat/' in p:
            t['aot'] += 1
        for k in KEYS:
            t[k] += c[k]
        for i in range(4):
            t['near%d' % i] += c['Near'][i]
            t['far%d' % i] += c['Far'][i]
        t['noven'] += c['NoVenFar']
    return t


L = ['# %%gs sizing, snapshot %s (host pids, t=%.0f)' % (label, T), '']
L += ['zygote64: %s; zygote children: %d' % (zy['pid'] if zy else None, len(kids)), '']
L += ['## per process (executable ELF mappings, whole text assumed patched)', '',
      '| process | pid | ELF files (AOT) | sites | far D/W/P/N | near D/W/P/N | far veneer MiB (budget 28.75) | near veneer MiB | pins at4/at5 (1632/8192) | text MiB | pages with sites | pages with 0x65 | patch s (sitepg x 40-120us) | patch s (pg65 x 40-120us) |',
      '|---|---|---|---|---|---|---|---|---|---|---|---|---|---|']


def row(name, pid, files):
    t = total(files)
    return '| %s | %s | %d (%d) | %d | %d/%d/%d/%d | %d/%d/%d/%d | %.2f | %.2f | %d/%d | %.1f | %d | %d | %.2f-%.2f | %.2f-%.2f |' % (
        name, pid, t['files'], t['aot'], t['Sites'], t['far0'], t['far1'], t['far2'], t['far3'], t['near0'], t['near1'], t['near2'], t['near3'],
        t['VenFar'] / MIB, t['VenNear'] / MIB, t['FarPin4'], t['FarPin5'], t['Text'] / MIB, t['SitePages'], t['Pages65'],
        t['SitePages'] * 40e-6, t['SitePages'] * 120e-6, t['Pages65'] * 40e-6, t['Pages65'] * 120e-6)


summary = {}
for pid in chosen:
    L.append(row(info[pid]['name'], pid, info[pid]['files']))
    t = total(info[pid]['files'])
    summary[info[pid]['name']] = dict(t)
union = set()
for pid in info:
    union |= set(info[pid]['files'])
L += ['', 'union of all zygote64 children + zygote64: %d files; totals of the union (each file once): %s' % (len(union), dict(total(union)))]

# ---- addresses across zygote64's children ----
L += ['', '## addresses of the executable mappings, children against zygote64', '',
      '| child | ELF files | mapped by zygote64 too | same address as zygote64 | different address | not in zygote64 | sites in same-address files | sites in other files |', '|---|---|---|---|---|---|---|---|']
if zy:
    zf = info[zy['pid']]['files']
    diffs = []
    for p in kids:
        pf = info[p['pid']]['files']
        same = [f for f in pf if f in zf and pf[f] == zf[f] and cache.get(f)]
        dif = [f for f in pf if f in zf and pf[f] != zf[f] and cache.get(f)]
        new = [f for f in pf if f not in zf and cache.get(f)]
        s = lambda fs: sum(cache[f]['Sites'] for f in fs)
        L.append('| %s | %d | %d | %d | %d | %d | %d | %d |' % (p['name'], len([f for f in pf if cache.get(f)]), len(same) + len(dif), len(same), len(dif), len(new), s(same), s(dif) + s(new)))
        diffs += [(p['name'], f, zf[f], pf[f]) for f in dif]
    if diffs:
        L += ['', 'files at a different address than in zygote64 (first 15): ' + '; '.join('%s in %s: zygote %s child %s' % (d[1], d[0], ','.join('%x' % a for a in d[2]), ','.join('%x' % a for a in d[3])) for d in diffs[:15])]
    boot = [f for f in zf if f.endswith('.oat') and ('boot' in os.path.basename(f))]
    L += ['', 'boot image .oat files in zygote64 (path: start, sites): ' + '; '.join('%s: %x, %d' % (f, zf[f][0], cache[f]['Sites'] if cache.get(f) else -1) for f in sorted(boot))]

# ---- JIT ----
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
md.skipdata = True


def read_region(pid, start, end):
    buf = bytearray()
    try:
        fd = os.open('/proc/%d/mem' % pid, os.O_RDONLY)
    except Exception as e:
        return None, str(e)
    err = ''
    pos = start
    while pos < end:
        n = min(1 << 20, end - pos)
        try:
            b = os.pread(fd, n, pos)
            if not b:
                break
            buf += b
            pos += len(b)
        except Exception as e:
            err = str(e)
            buf += bytes(n)  # (an unreadable stretch counts as zeros)
            pos += n
    os.close(fd)
    return bytes(buf), err


def gs_count(code):
    forms = collections.Counter()
    insns = 0
    for i in md.disasm(code, 0):
        insns += 1
        if i.id == 0:
            continue
        seg = None
        for o in i.operands:
            if o.type == X.X86_OP_MEM and o.mem.segment == X.X86_REG_GS:
                seg = o
        if seg is None:
            continue
        m = i.mnemonic
        if m.startswith('call') or m.startswith('jmp'):
            f = 'call_jmp'
        elif m.startswith('mov') and i.operands[0].type == X.X86_OP_MEM and i.operands[0].mem.segment == X.X86_REG_GS:
            f = 'store'
        elif m.startswith('mov'):
            f = 'load'
        elif m.startswith(('cmp', 'test', 'add', 'sub', 'inc', 'dec', 'and', 'or', 'xor')):
            f = 'cmp_test_arith'
        else:
            f = 'other:' + m
        forms[f] += 1
    return insns, forms


jit = {}
for pid in chosen:
    pn = info[pid]['name']
    ms = [m for m in maps(pid) if re.search(r'jit', m['path'])]
    rec = dict(mappings=[dict(start='%x' % m['start'], size=m['end'] - m['start'], perms=m['perms'], path=m['path']) for m in ms], exec=[])
    for k, m in enumerate(ms):
        if 'x' not in m['perms']:
            continue
        code, err = read_region(pid, m['start'], m['end'])
        if code is None:
            rec['exec'].append(dict(start='%x' % m['start'], error=err))
            continue
        nz = len(code) - code.count(0)
        # the used part: up to the last non-zero byte (the cache fills from its start)
        used = len(code.rstrip(b'\0'))
        insns, forms = gs_count(code[:used])
        n = sum(forms.values())
        f = os.path.join(tmp, 'jit-%s-%s-%d.bin' % (label, pn, k))
        open(f, 'wb').write(code[:used])
        g = subprocess.run([gssize, '-raw', '-shapes', '8', f], capture_output=True, text=True).stdout
        os.remove(f)
        rec['exec'].append(dict(start='%x' % m['start'], size=len(code), used=used, nonzero=nz, insns=insns, gs=n, per_kb=1024.0 * n / max(used, 1), forms=dict(forms), err=err, gssize=g[:3000]))
    jit[pn] = rec
json.dump(dict(label=label, time=T, jit=jit, summary=summary), open(os.path.join(out, 'dyn-%s.json' % label), 'w'), indent=1)

L += ['', '## JIT code cache (executable mappings whose name has "jit")', '']
for pn, rec in jit.items():
    L.append('### %s' % pn)
    for m in rec['mappings']:
        L.append('- map %s size %d KiB %s %s' % (m['start'], m['size'] // 1024, m['perms'], m['path']))
    for e in rec['exec']:
        if 'error' in e:
            L.append('- exec view %s: unreadable: %s' % (e['start'], e['error']))
            continue
        L.append('- exec view %s: %d KiB mapped, %d KiB used, %d KiB nonzero, %d insns decoded, %d %%gs insns (%.2f per KB used), forms %s, read errors: %s' % (
            e['start'], e['size'] // 1024, e['used'] // 1024, e['nonzero'] // 1024, e['insns'], e['gs'], e['per_kb'], e['forms'], e['err'][:80]))
        L.append('  gssize -raw (planner over the used part):')
        L += ['    ' + x for x in e['gssize'].splitlines()[:14]]
    L.append('')

# rate against snapshot A
a = os.path.join(out, 'dyn-A.json')
if label != 'A' and os.path.exists(a):
    A = json.load(open(a))
    dt = T - A['time']
    L += ['## JIT growth since snapshot A (%.0f s)' % dt, '']
    for pn, rec in jit.items():
        for e in rec['exec']:
            if 'error' in e:
                continue
            e0 = next((x for x in A['jit'].get(pn, {}).get('exec', []) if x.get('start') == e['start'] and 'gs' in x), None)
            if e0:
                L.append('- %s: used %d -> %d KiB, %%gs insns %d -> %d: +%d sites in %.0f s = %.1f per s, +%d KiB code (%.1f KiB/s)' % (
                    pn, e0['used'] // 1024, e['used'] // 1024, e0['gs'], e['gs'], e['gs'] - e0['gs'], dt, (e['gs'] - e0['gs']) / dt, (e['used'] - e0['used']) // 1024, (e['used'] - e0['used']) / 1024 / dt))
            else:
                L.append('- %s %s: not in snapshot A (%d %%gs insns, %d KiB used)' % (pn, e['start'], e['gs'], e['used'] // 1024))
open(os.path.join(out, 'report-%s.md' % label), 'w').write('\n'.join(L) + '\n')
print('\n'.join(L))
