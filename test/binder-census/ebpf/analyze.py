#!/usr/bin/env python3
"""eBPF census for ADR 0079: static scan of Android's BPF ELF objects joined with
what the kernel loaded (bpftool). Inputs are untrusted data: parsed, never run.

  analyze.py tplist ELFDIR
  analyze.py report ELFDIR BPF_H LAYOUTS PROG_JSON PINNED_JSON MAP_JSON XLATED_DIR LOGCAT LOADER.cpp...

Helper names come from the runner's uapi bpf.h (FN(name, id) mapper), section
prefixes from the Android loaders' sectionNameTypes tables, context field names
from clang's record layouts of the uapi structs: nothing is written from memory.
"""
import collections
import glob
import json
import os
import re
import struct
import sys

SHF_EXECINSTR = 0x4
SHT_SYMTAB, SHT_REL = 2, 9

CTX = {
    'SOCKET_FILTER': '__sk_buff', 'SCHED_CLS': '__sk_buff', 'SCHED_ACT': '__sk_buff',
    'CGROUP_SKB': '__sk_buff', 'XDP': 'xdp_md', 'CGROUP_SOCK': 'bpf_sock',
    'CGROUP_SOCK_ADDR': 'bpf_sock_addr', 'CGROUP_SOCKOPT': 'bpf_sockopt',
    'CGROUP_DEVICE': 'bpf_cgroup_dev_ctx', 'SOCK_OPS': 'bpf_sock_ops',
}
SIZE = {0x00: 4, 0x08: 2, 0x10: 1, 0x18: 8}
ATOMIC = {0x00: 'add', 0x01: 'fetch_add', 0x40: 'or', 0x41: 'fetch_or', 0x50: 'and',
          0x51: 'fetch_and', 0xa0: 'xor', 0xa1: 'fetch_xor', 0xe1: 'xchg', 0xf1: 'cmpxchg'}


class Elf:
    def __init__(self, data):
        if data[:4] != b'\x7fELF' or data[4] != 2 or data[5] != 1:
            raise ValueError('not ELF64 LE')
        self.d = data
        shoff, = struct.unpack_from('<Q', data, 0x28)
        shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 0x3a)
        self.secs = []
        for i in range(shnum):
            n, t, fl, _a, off, sz, link, info, _al, es = struct.unpack_from(
                '<IIQQQQIIQQ', data, shoff + i * shentsize)
            self.secs.append(dict(i=i, nameoff=n, type=t, flags=fl, off=off, size=sz,
                                  link=link, info=info, entsize=es))
        strtab = self.raw(self.secs[shstrndx])
        for s in self.secs:
            s['name'] = cstr(strtab, s['nameoff'])
        self.syms = []
        for s in self.secs:
            if s['type'] == SHT_SYMTAB:
                st = self.raw(self.secs[s['link']])
                raw = self.raw(s)
                for o in range(0, len(raw) - 23, 24):
                    n, info, _oth, shndx, val, sz = struct.unpack_from('<IBBHQQ', raw, o)
                    self.syms.append(dict(name=cstr(st, n), info=info, shndx=shndx, value=val, size=sz))

    def raw(self, s):
        return self.d[s['off']:s['off'] + s['size']]

    def sec(self, name):
        return next((s for s in self.secs if s['name'] == name), None)


def cstr(b, o):
    e = b.find(b'\0', o)
    return b[o:e if e >= 0 else len(b)].decode('latin1')


def helpers(bpf_h):
    m = {}
    for name, i in re.findall(r'FN\((\w+),\s*(\d+)', open(bpf_h).read()):
        m[int(i)] = name
    return m


def sec_types(files):
    t = []
    for f in files:
        for p, ty, at in re.findall(r'\{"([\w/]+)",\s*BPF_PROG_TYPE_(\w+),\s*(\w+)\}', open(f).read()):
            t.append((p, ty, at))
    return sorted(set(t), key=lambda x: -len(x[0]))


def layouts(path):
    """struct name -> sorted [(offset, leaf field name)] from clang -fdump-record-layouts."""
    out, cur = {}, None
    for line in open(path, errors='replace'):
        if line.startswith('*** Dumping AST Record Layout'):
            cur = None
            continue
        m = re.match(r'^\s*(\d+)(?::[\d-]+)? \|( +)(.+?)\s*$', line)
        if not m:
            continue
        off, depth, text = int(m.group(1)), (len(m.group(2)) - 1) // 2, m.group(3)
        if depth == 0:
            name = text.split()[-1]
            cur = name if text.startswith('struct ') and name not in out else None
            if cur:
                out[cur] = []
            continue
        if cur is None or (re.match(r'^(struct|union) ', text) and '*' not in text):
            continue
        toks = text.split()
        if len(toks) >= 2:
            out[cur].append((off, toks[-1]))
    return {k: sorted(set(v)) for k, v in out.items()}


def field(lay, off):
    best = None
    for o, n in lay or []:
        if o <= off:
            best = (o, n)
    if not best:
        return '+%d' % off
    return best[1] if best[0] == off else '%s+%d' % (best[1], off - best[0])


def scan(insns, relmap, hnames):
    """Linear scan: helpers, calls, LD_ABS/IND, atomics, ctx accesses (ctx starts in r1)."""
    r = dict(n=len(insns), helpers=collections.Counter(), bpf2bpf=0, kfunc=0, ldabs=0,
             atomics=collections.Counter(), reads=set(), writes=set(), maps=set(), jmp32=0, ldimm64=0)
    alias = {1}
    i = 0
    while i < len(insns):
        code, regs, off, imm = insns[i]
        dst, src = regs & 0xf, regs >> 4
        cls = code & 7
        if i in relmap:
            r['maps'].add(relmap[i])
        if code == 0x18:  # ld_imm64: two slots
            r['ldimm64'] += 1
            alias.discard(dst)
            i += 2
            continue
        if code == 0x85:
            if src == 0:
                r['helpers'][hnames.get(imm, 'helper#%d' % imm)] += 1
            elif src == 1:
                r['bpf2bpf'] += 1
            elif src == 2:
                r['kfunc'] += 1
            alias -= {0, 1, 2, 3, 4, 5}
        elif cls == 0 and (code & 0xe0) in (0x20, 0x40):  # LD_ABS / LD_IND
            r['ldabs'] += 1
            alias -= {0, 1, 2, 3, 4, 5}
        elif code == 0xbf:  # mov64 reg
            (alias.add if src in alias else alias.discard)(dst)
        elif cls == 1 and (code & 0xe0) == 0x60:  # LDX MEM
            if src in alias:
                r['reads'].add((off, SIZE[code & 0x18]))
            alias.discard(dst)
        elif cls in (2, 3) and (code & 0xe0) == 0x60:  # ST/STX MEM
            if dst in alias:
                r['writes'].add((off, SIZE[code & 0x18]))
        elif cls == 3 and (code & 0xe0) == 0xc0:  # atomic
            r['atomics'][ATOMIC.get(imm, 'atomic#%x' % imm) + ('64' if code & 0x18 == 0x18 else '32')] += 1
        elif cls in (4, 7):
            alias.discard(dst)
        elif cls == 6:
            r['jmp32'] += 1
        i += 1
    return r


def u32sec(e, name, default):
    sec = e.sec(name)
    return struct.unpack_from('<I', e.raw(sec))[0] if sec and sec['size'] >= 4 else default


# Field offsets of Android 15's struct bpf_map_def / bpf_prog_def
# (packages/modules/Connectivity staticlibs/native/bpf_headers/include/bpf/bpf_map_def.h).
def mapdef(raw, o, size):
    w = struct.unpack_from('<12I', raw, o) if size >= 48 else struct.unpack_from('<5I', raw, o) + (0,) * 7
    bits = raw[o + 113] if size > 113 else 0
    return dict(type=w[0], key=w[1], value=w[2], max=w[3], flags=w[4], blmin=w[8], blmax=w[9] or 0x10000,
                min_kver=w[10], max_kver=w[11] or 0xffffffff, bits=bits)


def progdef(raw, o, size):
    uid, gid, mn, mx = struct.unpack_from('<4I', raw, o)
    blmin, blmax = struct.unpack_from('<2I', raw, o + 20) if size >= 28 else (0, 0x10000)
    return dict(min_kver=mn, max_kver=mx, optional=raw[o + 16], bits=raw[o + 17], blmin=blmin, blmax=blmax or 0x10000)


def objs(elfdir):
    for p in sorted(glob.glob(os.path.join(elfdir, '**', '*.o'), recursive=True)):
        try:
            yield p, Elf(open(p, 'rb').read())
        except Exception as e:  # noqa: BLE001 - census: record and go on
            print('# %s: %s' % (p, e))


def tplist(elfdir):
    seen = set()
    for _p, e in objs(elfdir):
        for s in e.secs:
            m = re.match(r'^tracepoint/([\w]+)/([\w]+)', s['name'])
            if m and m.group(0) not in seen:
                seen.add(m.group(0))
                print('%s/%s' % (m.group(1), m.group(2)))


LOADER_VER = 0x2e  # NetBpfLoad's version in this image (logcat: "BpfLoader version 0x0002e")
IGN_USERDEBUG, IGN_X86_64 = 1 << 2, 1 << 6
KVERS = [(4, 19, 0), (5, 4, 0), (5, 10, 0), (5, 15, 0), (6, 1, 0), (6, 6, 0)]


def kv(t):
    return (t[0] << 24) | (t[1] << 16) | t[2]


def load_elfs(elfdir, hn, st):
    """Programs and maps with their loader conditions (Android 15 loaders' rules)."""
    progs, maps, info = [], [], []
    for p, e in objs(elfdir):
        rel = os.path.relpath(p, elfdir)
        mainline = rel.startswith('apex')
        names = [s['name'] for s in e.secs]
        obj_ok = True
        if mainline:
            lo, hi = u32sec(e, 'bpfloader_min_ver', 0), u32sec(e, 'bpfloader_max_ver', 0x10000)
            obj_ok = lo <= LOADER_VER < hi and u32sec(e, 'netbpfload_min_ver', 0) <= LOADER_VER
        msz, psz = u32sec(e, 'size_of_bpf_map_def', 0), u32sec(e, 'size_of_bpf_prog_def', 0)
        text = e.sec('.text')
        lic = e.sec('license')
        info.append('- %s: loader-accepted=%s license=%r critical=%s BTF=%s BTF.ext=%s .maps=%s .text=%d bytes, map_def=%s prog_def=%s' % (
            rel, obj_ok, cstr(e.raw(lic), 0) if lic else None,
            cstr(e.raw(e.sec('critical')), 0) if e.sec('critical') else '-',
            '.BTF' in names, '.BTF.ext' in names, '.maps' in names, text['size'] if text else 0, msz or '-', psz or '-'))
        obj = re.sub(r'@.*$', '', os.path.basename(p)[:-2])
        msec, psec = e.sec('maps'), e.sec('progs')
        if msec:
            raw = e.raw(msec)
            for y in e.syms:
                if y['shndx'] == msec['i'] and y['size'] >= 20:
                    m = mapdef(raw, y['value'], y['size'])
                    m.update(name=y['name'], obj=obj, path=rel, mainline=mainline, obj_ok=obj_ok)
                    maps.append(m)
        pdefs = {}
        if psec:
            raw = e.raw(psec)
            for y in e.syms:
                if y['shndx'] == psec['i'] and y['size'] >= 16:
                    pdefs[y['name']] = progdef(raw, y['value'], y['size'])
        for s in e.secs:
            if not (s['flags'] & SHF_EXECINSTR) or not s['size'] or s['name'] == '.text':
                continue
            raw = e.raw(s)
            insns = [struct.unpack_from('<BBhi', raw, o) for o in range(0, len(raw) - 7, 8)]
            relmap = {}
            for rs in e.secs:
                if rs['type'] == SHT_REL and rs['info'] == s['i']:
                    rr = e.raw(rs)
                    for o in range(0, len(rr) - 15, 16):
                        ro, inf = struct.unpack_from('<QQ', rr, o)
                        y = e.syms[inf >> 32] if (inf >> 32) < len(e.syms) else None
                        if y:
                            tgt = e.secs[y['shndx']]['name'] if 0 < y['shndx'] < len(e.secs) else 'UNDEF'
                            relmap[ro // 8] = '%s:%s' % (tgt, y['name'])
            ty = next(((t, a) for pre, t, a in st if s['name'].startswith(pre)), ('?', '?'))
            fn = next((y['name'] for y in e.syms if y['shndx'] == s['i'] and (y['info'] & 0xf) == 2), None)
            r = scan(insns, relmap, hn)
            r.update(obj=obj, path=rel, sec=s['name'], type=ty[0], attach=ty[1], mainline=mainline, obj_ok=obj_ok,
                     crit=cstr(e.raw(e.sec('critical')), 0) if e.sec('critical') else '',
                     pin='prog_%s_%s' % (obj, re.sub(r'\$.*$', '', s['name']).replace('/', '_')),
                     d=pdefs.get('%s_def' % fn) if fn else None)
            progs.append(r)
    return progs, maps, info


def selected(x, k):
    """Would the loader load this program or map on kernel version k (userdebug, x86_64)?"""
    if not x['obj_ok']:
        return False
    d = x.get('d', x)
    if d is None:
        return True
    if not d['min_kver'] <= k < d['max_kver']:
        return False
    if x['mainline'] and (not d['blmin'] <= LOADER_VER < d['blmax'] or d['bits'] & (IGN_USERDEBUG | IGN_X86_64)):
        return False
    return True


def pick(progs, k):
    """Selected programs, first section per pin: the loader reuses an existing pin for later variants."""
    out, seen = [], set()
    for r in progs:
        if selected(r, k) and r['pin'] not in seen:
            seen.add(r['pin'])
            out.append(r)
    return out


def ctxnames(r, lay):
    L = lay.get(CTX.get(r['type'], ''), None)
    f = (lambda o: field(L, o)) if L else (lambda o: '+%d' % o)
    return sorted({f(o) + '/%d' % sz for o, sz in r['reads']}), sorted({f(o) + '/%d' % sz for o, sz in r['writes']}), \
        ({'data', 'data_end'} <= {f(o) for o, _ in r['reads']})


def union(sel, lay, hn, title):
    print('\n## %s (%d programs)\n' % (title, len(sel)))
    hid = {v: k for k, v in hn.items()}
    byh = collections.defaultdict(set)
    for r in sel:
        for h in r['helpers']:
            byh[h].add(r['type'])
    print('helpers (%d): ' % len(byh) + '; '.join('%s#%s [%s]' % (h, hid.get(h, '?'), ','.join(sorted(t)))
                                                 for h, t in sorted(byh.items(), key=lambda x: hid.get(x[0], 999))))
    print('\ntypes: ' + ', '.join('%s %d' % x for x in sorted(collections.Counter(r['type'] for r in sel).items())))
    print('attach (loader expected_attach_type): ' + ', '.join('%s %d' % x for x in sorted(collections.Counter(r['attach'] for r in sel).items())))
    ctx = collections.defaultdict(lambda: [set(), set()])
    for r in sel:
        rd, wr, _ = ctxnames(r, lay)
        c = CTX.get(r['type'], r['type'] + '(raw offsets)')
        ctx[c][0].update(rd)
        ctx[c][1].update(wr)
    for c, (rd, wr) in sorted(ctx.items()):
        print('ctx %s: read {%s} write {%s}' % (c, ' '.join(sorted(rd)), ' '.join(sorted(wr))))
    tot = collections.Counter()
    for r in sel:
        for k in ('bpf2bpf', 'kfunc', 'ldabs', 'jmp32'):
            tot[k] += r[k]
        for a in r['atomics']:
            tot['atomic:' + a] += r['atomics'][a]
        tot['tail_call'] += r['helpers'].get('tail_call', 0)
        tot['direct_packet_access_progs'] += ctxnames(r, lay)[2]
    print('features: ' + ', '.join('%s=%d' % x for x in sorted(tot.items())))
    print('max insns (ELF): %d; total insns: %d' % (max([r['n'] for r in sel] or [0]), sum(r['n'] for r in sel)))


def kdiff(progs, a, b):
    """Programs (by pin) selected at reported version a vs b, and pins whose chosen variant differs."""
    pa = {r['pin']: r for r in pick(progs, kv(a))}
    pb = {r['pin']: r for r in pick(progs, kv(b))}
    va, vb = '%d.%d.%d' % a, '%d.%d.%d' % b
    print('\n## Program diff %s vs %s\n' % (va, vb))
    print('%s: %d pins; %s: %d pins; %s subset of %s: %s' % (va, len(pa), vb, len(pb), va, vb, set(pa) <= set(pb)))
    print('\n| change | pin | section at %s | section at %s | type | attach (loader) | kver | optional | critical |' % (va, vb))
    print('|---|---|---|---|---|---|---|---|---|')
    for pin in sorted(set(pa) | set(pb), key=lambda p: ((pb.get(p) or pa.get(p))['path'], p)):
        x, y = pa.get(pin), pb.get(pin)
        ch = 'only ' + vb if not x else 'only ' + va if not y else 'variant' if x['sec'] != y['sec'] else 'same'
        r = y or x
        d = r['d'] or {}
        print('| %s | %s | %s | %s | %s | %s | %s | %s | %s |' % (
            ch, pin, x['sec'] if x else '-', y['sec'] if y else '-', r['type'], r['attach'],
            '[%x,%x)' % (d.get('min_kver', 0), d.get('max_kver', 0)) if d else '-', d.get('optional', '-'), r['crit'] or '-'))


def report(elfdir, bpf_h, lay_path, prog_json, pinned_json, map_json, xdir, logcat, loaders):
    hn, st, lay = helpers(bpf_h), sec_types(loaders), layouts(lay_path)
    progs, maps, info = load_elfs(elfdir, hn, st)
    print('# eBPF census report\n')
    print('helpers in %s: %d; loader section prefixes: %d; ctx layouts: %s' % (
        bpf_h, len(hn), len(st), ', '.join('%s(%d)' % (k, len(v)) for k, v in sorted(lay.items()) if k in CTX.values())))
    print('\n## ELF objects\n')
    print('\n'.join(info))

    pinned, pin_by_id = {}, {}
    try:
        for q in json.load(open(pinned_json)):
            pin_by_id[q['id']] = q.get('pinned', [])
            for pp in q.get('pinned', []):
                pinned[os.path.basename(pp)] = q
    except Exception as e:  # noqa: BLE001
        print('# pinned json: %s' % e)
    kernel = None
    m = re.search(r'kvers:([0-9a-f]+)', open(logcat, errors='replace').read() if os.path.exists(logcat) else '')
    if m:
        kernel = int(m.group(1), 16)
    kernel = kernel or kv((7, 0, 0))

    # Validate the selection model against what the runner actually pinned.
    pred = pick(progs, kernel)
    predpins = collections.Counter(r['pin'] for r in pred)
    actual = {n for n in pinned if n.startswith('prog_')}
    print('\n## Selection model vs runner (kernel %#x)\n' % kernel)
    print('predicted programs %d (distinct pins %d), pinned programs %d' % (len(pred), len(predpins), len(actual)))
    print('predicted, not pinned: %s' % sorted(set(predpins) - actual))
    print('pinned, not predicted: %s' % sorted(actual - set(predpins)))
    print('pins predicted twice: %s' % sorted(p for p, c in predpins.items() if c > 1))
    predmaps = [x for x in maps if selected(x, kernel)]
    print('predicted maps %d: %s' % (len(predmaps), ', '.join('%s %d' % c for c in sorted(collections.Counter(x['type'] for x in predmaps).items()))))

    print('\n## Programs loaded on the runner (ELF scan)\n')
    print('| object | section | type | attach (loader) | insns | helpers | ctx reads | ctx writes | maps | other | kver | optional |')
    print('|---|---|---|---|---|---|---|---|---|---|---|---|')
    for r in pred:
        rd, wr, dpa = ctxnames(r, lay)
        other = ['%s=%d' % (k, r[k]) for k in ('bpf2bpf', 'kfunc', 'ldabs', 'jmp32') if r[k]]
        if r['atomics']:
            other.append('atomics=' + ','.join(sorted(r['atomics'])))
        if dpa:
            other.append('direct-packet-access')
        d = r['d'] or {}
        print('| %s | %s | %s | %s | %d | %s | %s | %s | %s | %s | %s | %s |' % (
            r['path'], r['sec'], r['type'], r['attach'], r['n'],
            ' '.join('%s(%d)' % x for x in sorted(r['helpers'].items())), ' '.join(rd), ' '.join(wr),
            ' '.join(sorted(m2.split(':')[1] for m2 in r['maps'])), ' '.join(other),
            '[%x,%x)' % (d.get('min_kver', 0), d.get('max_kver', 0)) if d else '-', d.get('optional', '-')))

    union(pred, lay, hn, 'Union, runner kernel')
    for t in KVERS:
        sel = pick(progs, kv(t))
        ms = [x for x in maps if selected(x, kv(t))]
        print('\n### kernel %d.%d.%d: %d programs, %d maps (%s)' % (t + (len(sel), len(ms), ', '.join(
            '%d:%d' % c for c in sorted(collections.Counter(x['type'] for x in ms).items())))))
        hs = set(h for r in sel for h in r['helpers'])
        hs0 = set(h for r in pred for h in r['helpers'])
        print('types: ' + ', '.join('%s %d' % x for x in sorted(collections.Counter(r['type'] for r in sel).items())))
        print('helpers beyond runner set: %s; runner helpers not used: %s' % (sorted(hs - hs0), sorted(hs0 - hs)))
    kdiff(progs, KVERS[0], KVERS[-1])
    union([r for r in progs if r['obj_ok']], lay, hn, 'Union, every section of loader-accepted objects (any kernel)')

    print('\n## Loaded programs (kernel view, pinned in the container)\n')
    try:
        pj = json.load(open(prog_json))
    except Exception as e:  # noqa: BLE001
        pj = []
        print('# prog json: %s' % e)
    print('| id | type | name | xlated insns | run_cnt | run_time_ns | maps | xlated calls | pinned |')
    print('|---|---|---|---|---|---|---|---|---|')
    for q in pj:
        if q.get('id') not in pin_by_id:
            continue
        xl = os.path.join(xdir, '%d.txt' % q['id'])
        txt = open(xl).read() if os.path.exists(xl) else ''
        calls = collections.Counter(re.findall(r'call (\S+?)#', txt))
        print('| %s | %s | %s | %s | %s | %s | %s | %s | %s |' % (
            q.get('id'), q.get('type'), q.get('name', ''), q.get('bytes_xlated', 0) // 8,
            q.get('run_cnt', ''), q.get('run_time_ns', ''), ','.join(map(str, q.get('map_ids', []))),
            ' '.join('%s(%d)' % x for x in sorted(calls.items())), ' '.join(pin_by_id.get(q['id'], []))))
    print('\n## Maps (kernel view, pinned in the container)\n')
    try:
        mj = {q['id']: q for q in json.load(open(map_json))}
        mp = json.load(open(pinned_json.replace('prog-show', 'map-show')))
    except Exception as e:  # noqa: BLE001
        mj, mp = {}, []
        print('# map json: %s' % e)
    print('| id | type | name | key | value | max_entries | flags | bytes_memlock | pinned |')
    print('|---|---|---|---|---|---|---|---|---|')
    c = collections.Counter()
    for q in mp:
        if not q.get('pinned'):
            continue
        c[q.get('type')] += 1
        print('| %s | %s | %s | %s | %s | %s | %s | %s | %s |' % (
            q.get('id'), q.get('type'), q.get('name', ''), q.get('bytes_key'), q.get('bytes_value'),
            q.get('max_entries'), q.get('flags'), mj.get(q['id'], q).get('bytes_memlock'), ' '.join(q.get('pinned'))))
    print('\npinned map types: ' + ', '.join('%s %d' % x for x in sorted(c.items())))


if __name__ == '__main__':
    if sys.argv[1] == 'tplist':
        tplist(sys.argv[2])
    elif sys.argv[1] == 'report':
        report(*sys.argv[2:10], loaders=sys.argv[10:])
