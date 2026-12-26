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


def kver_ranges(logcat):
    r = {}
    for m in re.finditer(r'cs\[\d+\]\.name:(\S+) min_kver:([0-9a-f]+) \.max_kver:([0-9a-f]+) \(kvers:([0-9a-f]+)\)',
                         open(logcat, errors='replace').read() if os.path.exists(logcat) else ''):
        r[m.group(1)] = (int(m.group(2), 16), int(m.group(3), 16), int(m.group(4), 16))
    return r


def report(elfdir, bpf_h, lay_path, prog_json, pinned_json, map_json, xdir, logcat, loaders):
    hn, st, lay, kv = helpers(bpf_h), sec_types(loaders), layouts(lay_path), kver_ranges(logcat)
    print('# eBPF census report\n')
    print('helpers known from %s: %d; section prefixes: %d; layouts: %s\n' % (
        bpf_h, len(hn), len(st), ', '.join('%s(%d)' % (k, len(v)) for k, v in sorted(lay.items()))))
    progs = []
    print('## ELF objects\n')
    for p, e in objs(elfdir):
        names = [s['name'] for s in e.secs]
        lic = e.sec('license')
        print('- %s: %d sections; license=%r; critical=%s; BTF=%s BTF.ext=%s .maps=%s; maps=%d progs-defs=%d' % (
            os.path.relpath(p, elfdir), len(names), cstr(e.raw(lic), 0) if lic else None,
            cstr(e.raw(e.sec('critical')), 0) if e.sec('critical') else '-',
            '.BTF' in names, '.BTF.ext' in names, '.maps' in names,
            sum(1 for y in e.syms if e.sec('maps') and y['shndx'] == e.sec('maps')['i'] and y['size']),
            sum(1 for y in e.syms if e.sec('progs') and y['shndx'] == e.sec('progs')['i'])))
        msec = e.sec('maps')
        if msec:
            raw = e.raw(msec)
            for y in e.syms:
                if y['shndx'] == msec['i'] and y['size'] >= 20:
                    w = struct.unpack_from('<5I', raw, y['value'])
                    print('    map %s: type=%d key=%d value=%d max=%d flags=%#x (def size %d)' % ((y['name'],) + w + (y['size'],)))
        obj = re.sub(r'@.*$', '', os.path.basename(p)[:-2])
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
                        ro, info = struct.unpack_from('<QQ', rr, o)
                        y = e.syms[info >> 32] if (info >> 32) < len(e.syms) else None
                        if y:
                            tgt = e.secs[y['shndx']]['name'] if 0 < y['shndx'] < len(e.secs) else 'UNDEF'
                            relmap[ro // 8] = '%s:%s' % (tgt, y['name'])
            ty = next(((t, a) for pre, t, a in st if s['name'].startswith(pre)), ('?', '?'))
            r = scan(insns, relmap, hn)
            r.update(obj=obj, path=os.path.relpath(p, elfdir), sec=s['name'], type=ty[0], attach=ty[1])
            r['pin'] = 'prog_%s_%s' % (obj, re.sub(r'\$.*$', '', s['name']).replace('/', '_'))
            r['kver'] = kv.get(s['name'].replace('/', '_'))
            progs.append(r)
    pinned = {}
    try:
        for q in json.load(open(pinned_json)):
            for pp in q.get('pinned', []):
                pinned[os.path.basename(pp)] = q
    except Exception as e:  # noqa: BLE001
        print('# pinned json: %s' % e)

    def loaded(r):
        if r['pin'] not in pinned:
            return False
        if r['kver']:
            lo, hi, k = r['kver']
            return lo <= k < hi
        return True

    print('\n## Programs (ELF sections; L = loaded on the runner kernel)\n')
    print('| L | object | section | type | attach (loader) | insns | helpers | ctx reads | ctx writes | maps | other |')
    print('|---|---|---|---|---|---|---|---|---|---|---|')
    for r in progs:
        L = lay.get(CTX.get(r['type'], ''), None)
        reads = sorted({field(L, o) + '/%d' % sz for o, sz in r['reads']}) if L else sorted('+%d/%d' % x for x in r['reads'])
        writes = sorted({field(L, o) + '/%d' % sz for o, sz in r['writes']}) if L else sorted('+%d/%d' % x for x in r['writes'])
        other = []
        for k in ('bpf2bpf', 'kfunc', 'ldabs', 'jmp32'):
            if r[k]:
                other.append('%s=%d' % (k, r[k]))
        if r['atomics']:
            other.append('atomics=' + ','.join(sorted(r['atomics'])))
        names = {field(L, o) for o, _ in r['reads']} if L else set()
        if {'data', 'data_end'} <= names:
            other.append('direct-packet-access')
        r['readnames'], r['writenames'] = reads, writes
        print('| %s | %s | %s | %s | %s | %d | %s | %s | %s | %s | %s |' % (
            'L' if loaded(r) else '', r['path'], r['sec'], r['type'], r['attach'], r['n'],
            ' '.join('%s(%d)' % kv2 for kv2 in sorted(r['helpers'].items())),
            ' '.join(reads), ' '.join(writes), ' '.join(sorted(m.split(':')[1] for m in r['maps'])), ' '.join(other)))

    for scope, sel in (('loaded', [r for r in progs if loaded(r)]), ('all sections', progs)):
        print('\n## Union over %s programs (%d)\n' % (scope, len(sel)))
        byh = collections.defaultdict(set)
        for r in sel:
            for h in r['helpers']:
                byh[h].add(r['type'])
        hid = {v: k for k, v in hn.items()}
        print('helpers (%d): ' % len(byh) + '; '.join('%s#%s [%s]' % (h, hid.get(h, '?'), ','.join(sorted(t))) for h, t in sorted(byh.items(), key=lambda x: hid.get(x[0], 999))))
        byt = collections.Counter(r['type'] for r in sel)
        print('\ntypes: ' + ', '.join('%s %d' % kv2 for kv2 in sorted(byt.items())))
        ctx = collections.defaultdict(lambda: [set(), set()])
        for r in sel:
            c = CTX.get(r['type'], r['type'] + '(raw)')
            ctx[c][0].update(r['readnames'])
            ctx[c][1].update(r['writenames'])
        for c, (rd, wr) in sorted(ctx.items()):
            print('\nctx %s: read {%s} write {%s}' % (c, ' '.join(sorted(rd)), ' '.join(sorted(wr))))
        tot = collections.Counter()
        for r in sel:
            for k in ('bpf2bpf', 'kfunc', 'ldabs', 'jmp32'):
                tot[k] += r[k]
            for a in r['atomics']:
                tot['atomic:' + a] += r['atomics'][a]
            tot['tail_call'] += r['helpers'].get('tail_call', 0)
        print('\nfeatures: ' + ', '.join('%s=%d' % kv2 for kv2 in sorted(tot.items())))
        print('max insns: %d' % max([r['n'] for r in sel] or [0]))

    print('\n## Loaded programs (kernel view)\n')
    try:
        pj = json.load(open(prog_json))
    except Exception as e:  # noqa: BLE001
        pj = []
        print('# prog json: %s' % e)
    pin_by_id = {}
    try:
        for q in json.load(open(pinned_json)):
            pin_by_id[q['id']] = q.get('pinned', [])
    except Exception:  # noqa: BLE001
        pass
    print('| id | type | name | xlated insns | verified_insns | run_cnt | run_time_ns | maps | helpers (xlated) | pinned | pids |')
    print('|---|---|---|---|---|---|---|---|---|---|---|')
    for q in pj:
        xl = os.path.join(xdir, '%d.txt' % q['id'])
        calls = collections.Counter(re.findall(r'call (\w+)#', open(xl).read())) if os.path.exists(xl) else {}
        b2b = len(re.findall(r'call pc[+-]', open(xl).read())) if os.path.exists(xl) else 0
        print('| %s | %s | %s | %s | %s | %s | %s | %s | %s%s | %s | %s |' % (
            q.get('id'), q.get('type'), q.get('name', ''), q.get('bytes_xlated', 0) // 8, q.get('verified_insns', ''),
            q.get('run_cnt', ''), q.get('run_time_ns', ''), ','.join(map(str, q.get('map_ids', []))),
            ' '.join('%s(%d)' % kv2 for kv2 in sorted(calls.items())), ' bpf2bpf=%d' % b2b if b2b else '',
            ' '.join(pin_by_id.get(q.get('id'), [])), ' '.join('%s(%s)' % (x.get('comm'), x.get('pid')) for x in q.get('pids', []))))
    print('\n## Maps (kernel view)\n')
    try:
        mj = json.load(open(map_json))
    except Exception as e:  # noqa: BLE001
        mj = []
        print('# map json: %s' % e)
    print('| id | type | name | key | value | max_entries | flags | bytes_memlock | frozen | pids |')
    print('|---|---|---|---|---|---|---|---|---|---|')
    c = collections.Counter()
    for q in mj:
        c[q.get('type')] += 1
        print('| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |' % (
            q.get('id'), q.get('type'), q.get('name', ''), q.get('bytes_key'), q.get('bytes_value'),
            q.get('max_entries'), q.get('flags'), q.get('bytes_memlock'), q.get('frozen', ''),
            ' '.join('%s(%s)' % (x.get('comm'), x.get('pid')) for x in q.get('pids', []))))
    print('\nmap types: ' + ', '.join('%s %d' % kv2 for kv2 in sorted(c.items())))


if __name__ == '__main__':
    if sys.argv[1] == 'tplist':
        tplist(sys.argv[2])
    elif sys.argv[1] == 'report':
        report(*sys.argv[2:10], loaders=sys.argv[10:])
