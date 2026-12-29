# usage: maps.py ARM OUTFILE PKG... ; run as root inside the venv with capstone.
# Lists executable mappings that are not files on disk (anonymous, [anon:..], memfd,
# ashmem, [vdso]) for zygote64, system_server and the named app processes, dumps
# them from /proc/PID/mem and counts %gs instructions (capstone, skipdata) and 0x65 bytes.
import subprocess, sys, re
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
arm, outf, pkgs = sys.argv[1], sys.argv[2], sys.argv[3:]
init = int(subprocess.run(['docker', 'inspect', '-f', '{{.State.Pid}}', 'rd'], capture_output=True, text=True).stdout.strip() or 0)
import os
ppid, argv0, comm = {}, {}, {}
for d in os.listdir('/proc'):
    if not d.isdigit(): continue
    try:
        st = open(f'/proc/{d}/stat').read()
        ppid[int(d)] = int(st[st.rindex(')') + 2:].split()[1])
        comm[int(d)] = st[st.index('(') + 1:st.rindex(')')]
        argv0[int(d)] = open(f'/proc/{d}/cmdline', 'rb').read().split(b'\0')[0].decode(errors='replace')
    except Exception: pass
desc = {init} if init in ppid else set()
ch = True
while ch:
    ch = False
    for p, q in ppid.items():
        if q in desc and p not in desc: desc.add(p); ch = True
print(f'container init pid={init}, {len(desc)} descendant processes', flush=True)
for p in sorted(desc): print(f'  seen {p} comm={comm[p]} argv0={argv0[p]}', flush=True)
targets = []
for p in sorted(desc):
    for key in ['zygote64', 'system_server'] + pkgs:
        if os.path.basename(argv0[p]) == key or comm[p] == key[-15:] or comm[p] == key[:15]:
            targets.append((p, key)); break
md = Cs(CS_ARCH_X86, CS_MODE_64); md.skipdata = True
def count(buf):
    n = 0
    # decode contiguous non-zero runs of 4K pages
    i, L = 0, len(buf)
    while i < L:
        if not any(buf[i:i+4096]): i += 4096; continue
        j = i
        while j < L and any(buf[j:j+4096]): j += 4096
        for ins in md.disasm_lite(bytes(buf[i:j]), 0):
            if 'gs:' in ins[3]: n += 1
        i = j
    return n
rows = []; tot = {}
for pid, name in targets:
    try: maps = open(f'/proc/{pid}/maps').read().splitlines()
    except Exception as e: rows.append(f'{name} pid={pid}: maps unreadable {e}'); continue
    mem = open(f'/proc/{pid}/mem', 'rb', 0)
    for m in maps:
        f = m.split(None, 5)
        if len(f) < 5 or 'x' not in f[1]: continue
        path = f[5].strip() if len(f) > 5 else ''
        ondisk = path.startswith('/') and not path.startswith(('/memfd:', '/dev/ashmem', '/dev/zero'))
        if ondisk: continue
        a, b = (int(x, 16) for x in f[0].split('-'))
        try:
            mem.seek(a); buf = mem.read(b - a)
        except Exception as e:
            rows.append(f'{name:14} {pid:6} {f[0]} {b-a:>10} {f[1]} {path or "(anon)"}  READ FAILED {e}'); continue
        nz = sum(1 for i in range(0, len(buf), 4096) if any(buf[i:i+4096]))
        g = count(buf); raw = buf.count(b'\x65')
        rows.append(f'{name:14} {pid:6} {f[0]} {b-a:>10} {f[1]} {path or "(anon)"}  nonzero_pages={nz} gs_insns={g} byte0x65={raw}')
        tot[name] = tot.get(name, 0) + g
with open(outf, 'w') as o:
    o.write(f'arm={arm} targets={targets}\n')
    o.write('\n'.join(rows) + '\n')
    o.write(f'gs_insns per process: {tot}\n')
print(open(outf).read())
