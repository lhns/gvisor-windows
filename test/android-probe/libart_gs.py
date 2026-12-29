# usage: libart_gs.py libart.so OUT ; counts %gs instructions per function in libart.so.
# Symbols: .dynsym plus the LZMA .gnu_debugdata mini symtab.
import sys, io, lzma, re
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
path, outf = sys.argv[1], sys.argv[2]
f = open(path, 'rb'); elf = ELFFile(f)
syms = {}
def add(e):
    for sec in e.iter_sections():
        if sec.header.sh_type in ('SHT_SYMTAB', 'SHT_DYNSYM'):
            for s in sec.iter_symbols():
                if s['st_info']['type'] == 'STT_FUNC' and s['st_value']:
                    k = s['st_value']
                    if k not in syms or s['st_size'] > syms[k][1]: syms[k] = (s.name, s['st_size'])
add(elf); nd = len(syms)
gd = elf.get_section_by_name('.gnu_debugdata')
if gd: add(ELFFile(io.BytesIO(lzma.decompress(gd.data()))))
text = elf.get_section_by_name('.text')
base, off, size = text['sh_addr'], text['sh_offset'], text['sh_size']
f.seek(off); data = f.read(size)
addrs = sorted(a for a in syms if base <= a < base + size)
md = Cs(CS_ARCH_X86, CS_MODE_64); md.skipdata = True
def gs(b, a0):
    return sum(1 for i in md.disasm_lite(b, a0) if 'gs:' in i[3])
rows = []
for i, a in enumerate(addrs):
    nxt = addrs[i+1] if i+1 < len(addrs) else base + size
    n = syms[a][1] or nxt - a
    n = min(n, nxt - a) if syms[a][1] == 0 else n
    rows.append((syms[a][0], a, n, gs(data[a-base:a-base+n], a)))
tot = gs(data, base)
sym_total = sum(r[3] for r in rows)
cls = [('nterp/mterp/switch-interp entry (Nterp|nterp|Mterp|mterp|ExecuteSwitch|artInterpreter|ExecuteNterpImpl)', re.compile(r'Nterp|nterp|Mterp|mterp|ExecuteSwitch|artInterpreter|ExecuteNterpImpl')),
       ('art_quick_* trampolines', re.compile(r'^art_quick_|^_art_quick_')),
       ('other art::interpreter namespace (_ZN3art11interpreter)', re.compile(r'^_ZN3art11interpreter'))]
agg = {c[0]: [0, 0, 0] for c in cls}; agg['rest of libart (symbolized)'] = [0, 0, 0]
for n, a, sz, g in rows:
    for cn, rx in cls:
        if rx.search(n): k = cn; break
    else: k = 'rest of libart (symbolized)'
    agg[k][0] += 1; agg[k][1] += g; agg[k][2] += sz
with open(outf, 'w') as o:
    o.write(f'libart.so {path}: .text size={size} symbols(dynsym)={nd} symbols(total FUNC)={len(syms)} in .text={len(addrs)}\n')
    o.write(f'gs sites, whole .text linear sweep: {tot}; sum over symbolized functions: {sym_total}; unsymbolized/gap: {tot - sym_total}\n\n')
    o.write(f'{"class":100} {"funcs":>6} {"gs sites":>9} {"bytes":>9}\n')
    for k, v in agg.items(): o.write(f'{k:100} {v[0]:>6} {v[1]:>9} {v[2]:>9}\n')
    o.write('\nfunctions in the interpreter/trampoline classes, with their gs sites (all, incl. zero):\n')
    for n, a, sz, g in rows:
        if any(rx.search(n) for _, rx in cls): o.write(f'{g:>5} {sz:>8} {a:#x} {n}\n')
    o.write('\ntop 40 other functions by gs sites:\n')
    for n, a, sz, g in sorted(rows, key=lambda r: -r[3])[:40]:
        if not any(rx.search(n) for _, rx in cls): o.write(f'{g:>5} {sz:>8} {a:#x} {n}\n')
print(open(outf).read()[:6000])
