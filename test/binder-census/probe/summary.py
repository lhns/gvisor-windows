#!/usr/bin/env python3
"""Where redroid's init got to under runsc: its kmsg log, services started and
exited, execs that failed, the calls that failed, and the first fatal sign.
usage: summary.py BOOTLOG"""
import collections, re, sys
NUM = re.compile(r'\d+')
kmsg, execs, fails, devopen = [], collections.Counter(), collections.Counter(), collections.Counter()
started, exited, first_reboot = [], [], None
import os
if len(sys.argv) < 2 or not os.path.exists(sys.argv[1]): sys.exit('no boot log')
for line in open(sys.argv[1], errors='replace'):
    if 'PROBE reboot' in line and first_reboot is None:
        first_reboot = line.strip()[:300]
        continue
    e = re.search(r'\] \S+ E (?:write|writev)\((0x\w+ /dev/kmsg.*)\)$', line)
    if e:
        args = e.group(1)
        for s in re.findall(r'"((?:[^"\\]|\\.)*)"', args):
            if len(s) > 3:
                kmsg.append(s[:300])
                sm = re.search(r"starting service '([^']+)'", s)
                if sm: started.append(sm.group(1))
                em = re.search(r"Service '([^']+)' \(pid \d+\) (.*)", s)
                if em: exited.append(f'{em.group(1)}: {em.group(2)[:120]}')
        continue
    m = re.search(r'\] (\S+) X (\w+)\((.*)\) = (.*)$', line)
    if not m:
        continue
    comm, name, args, ret = m.groups()
    if False:
        for s in re.findall(r'"((?:[^"\\]|\\.)*)"', args):
            if len(s) > 3:
                kmsg.append(s[:300])
                sm = re.search(r"starting service '([^']+)'", s)
                if sm: started.append(sm.group(1))
                em = re.search(r"Service '([^']+)' \(pid \d+\) (.*)", s)
                if em: exited.append(f'{em.group(1)}: {em.group(2)[:120]}')
    elif name == 'execve':
        path = re.search(r'0x[0-9a-f]+ (/[^ ,]*)', args)
        execs[(path.group(1) if path else args[:60], 'ok' if not ret.startswith('-1') else ret[:60])] += 1
    elif name == 'openat' and ret.startswith('-1'):
        pm = re.search(r' (/(?:dev|sys|proc|apex|linkerconfig)[^ ,]*)', args)
        e = re.search(r'errno=\d+ \(([^)]*)\)', ret)
        if pm: devopen[(NUM.sub('N', pm.group(1)), e.group(1) if e else '')] += 1
    elif name == 'reboot' and first_reboot is None:
        first_reboot = line.strip()[:300]
    if ret.startswith('-1') and name not in ('openat', 'newfstatat', 'faccessat', 'readlinkat', 'statx', 'unlinkat', 'mkdirat', 'connect', 'nanosleep', 'futex', 'reboot', 'faccessat2'):
        e = re.search(r'errno=\d+ \(([^)]*)\)', ret)
        a = NUM.sub('N', re.sub(r'0x[0-9a-f]+', 'X', args))[:150]
        fails[(name, e.group(1) if e else ret[:30], a)] += 1
actions = list(dict.fromkeys(re.findall(r'processing action \(([^)]*)\)', '\n'.join(kmsg))))
out = [f'first reboot: {first_reboot}', 'init actions processed, in order: ' + '; '.join(actions),
       f'services started ({len(set(started))} distinct, {len(started)} starts): ' + ', '.join(sorted(set(started))),
       '\n== service exits (first 120)'] + exited[:120] + \
      ['\n== kmsg without backtrace frames, first 400 lines'] + [k for k in kmsg if not re.search(r'#\d+ pc |InitFatalReboot|Reboot ending|reboot call returned', k)][:400] + \
      ['\n== execve failures'] + [f'{c:>6} {k}' for k, c in execs.most_common() if k[1] != 'ok'][:60] + \
      [f'\nexecve ok: {sum(c for k, c in execs.items() if k[1] == "ok")}',
       '\n== failed opens under /dev /sys /proc /apex /linkerconfig'] + [f'{c:>6} {k}' for k, c in devopen.most_common(80)] + [
       '\n== failed calls'] + [f'{c:>6} {k}' for k, c in fails.most_common(150)]
print('\n'.join(out))
