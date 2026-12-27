#!/usr/bin/env python3
"""How far redroid's init got: init actions processed (in order), services
started and exited, the first fatal sign, failed execs and calls.
usage: summary.py runsc BOOTLOG [INSIDE]  (runsc --strace boot log; kmsg is read from
                                           init's writes to /dev/kmsg)
       summary.py native DMESG [INSIDE]   (host dmesg of a native boot)
INSIDE is the inside.sh output dir: crashes found in its tombstones and logcat
crash buffer are listed as 'crash: ' lines right after the first three lines.
Prints the summary; the first line is 'actions: N last: <action>'."""
import collections, glob, os, re, sys

NUM = re.compile(r'\d+')
# Strongest first: what made init reboot, then aborts, then softer signs.
FATAL = [re.compile(r) for r in (
    r"has 'reboot_on_failure' option and failed|Reboot start, reason|InitFatalReboot|sys\.powerctl",
    r'LOG\(FATAL\)|Check failed|Abort message|Fatal signal|received signal 6',
    r'critical process|crashed \d+ times')]


def kmsg_runsc(path):
    kmsg, execs, fails, opens, reboot = [], collections.Counter(), collections.Counter(), collections.Counter(), None
    for line in open(path, errors='replace'):
        e = re.search(r'\] \S+ E (?:write|writev)\((0x\w+ /dev/kmsg.*)\)$', line)
        if e:
            kmsg += [s[:300] for s in re.findall(r'"((?:[^"\\]|\\.)*)"', e.group(1)) if len(s) > 3]
            continue
        m = re.search(r'\] (\S+) X (\w+)\((.*)\) = (.*)$', line)
        if not m:
            continue
        comm, name, args, ret = m.groups()
        failed = ret.startswith('-1') or 'errno=' in ret
        err = re.search(r'errno=\d+ \(([^)]*)\)', ret)
        err = err.group(1) if err else ret[:30]
        if name == 'execve':
            p = re.search(r'0x[0-9a-f]+ (/[^ ,]*)', args)
            execs[(p.group(1) if p else args[:60], err if failed else 'ok')] += 1
        elif name == 'openat' and failed:
            p = re.search(r' (/(?:dev|sys|proc|apex|linkerconfig|data|metadata)[^ ,]*)', args)
            if p:
                opens[(NUM.sub('N', p.group(1)), err)] += 1
        elif name == 'reboot' and reboot is None:
            reboot = line.strip()[:300]
        if failed and name not in ('openat', 'newfstatat', 'faccessat', 'faccessat2', 'readlinkat', 'statx',
                                   'unlinkat', 'mkdirat', 'connect', 'nanosleep', 'futex', 'reboot'):
            a = NUM.sub('N', re.sub(r'0x[0-9a-f]+', 'X', args))[:150]
            fails[(comm, name, err, a)] += 1
    return kmsg, execs, fails, opens, reboot


def kmsg_native(path):
    out = []
    for line in open(path, errors='replace'):
        m = re.search(r'\]\s*(init: .*|\S+: .*)$', line)
        if m:
            out.append(m.group(1)[:300])
    return out


CRASH = re.compile(r'Abort message:|Fatal signal|signal \d+ \(|^backtrace:|>>> \S+ <<<|Cmdline:|^\s+#0\d pc ')


def crashes(inside):
    """First crash lines per file: tombstones, then the logcat crash buffer and logcat."""
    out, cmds = [], collections.Counter()
    names = sorted(glob.glob(os.path.join(inside, 'tombstones', '*'))) + \
        [os.path.join(inside, n) for n in ('logcat-crash.txt', 'logcat.txt', 'logcat-tail.txt')]
    for f in names:
        if f.endswith('.pb') or not os.path.isfile(f):
            continue
        seen = []
        for line in open(f, errors='replace'):
            if 'tombstones' in f and line.startswith('Cmdline:'):
                cmds[line] += 1
                if cmds[line] > 1:  # a restart loop writes the same tombstone again and again
                    seen = []
                    break
            if CRASH.search(line):
                seen.append(re.sub(r'^\S+\s+\S+\s+\d+\s+\d+\s+', '', line.strip())[:300])
            if len(seen) >= 8:
                break
        out += [f'crash: [{os.path.relpath(f, inside)}] {l}' for l in seen]
    return out + [f'crash: {c.strip()} dumped {n} tombstones' for c, n in cmds.items()]


def main():
    mode, path = sys.argv[1], sys.argv[2]
    if not os.path.exists(path):
        sys.exit(f'no log at {path}')
    execs = fails = opens = None
    reboot = None
    if mode == 'runsc':
        kmsg, execs, fails, opens, reboot = kmsg_runsc(path)
    else:
        kmsg = kmsg_native(path)
    text = '\n'.join(kmsg)
    actions = list(dict.fromkeys(re.findall(r'processing action \(([^)]*)\)', text)))
    started = re.findall(r"starting service '([^']+)'", text)
    exited = [f'{a}: {b[:120]}' for a, b in re.findall(r"Service '([^']+)' \(pid \d+\) (.*)", text)]
    fatal = next((k for r in FATAL for k in kmsg if r.search(k)), None)
    out = [f'actions: {len(actions)} last: {actions[-1] if actions else "-"}',
           f'first fatal sign: {fatal}', f'first reboot call: {reboot}'] + \
          (crashes(sys.argv[3]) if len(sys.argv) > 3 else []) + [
           'init actions processed, in order: ' + '; '.join(actions),
           f'services started ({len(set(started))} distinct, {len(started)} starts): ' + ', '.join(sorted(set(started))),
           '\n== service exits (first 120)'] + exited[:120]
    out += ['\n== kmsg without backtrace frames, first 500 lines'] + \
        [k for k in kmsg if not re.search(r'#\d+ pc |Reboot ending|reboot call returned', k)][:500]
    if execs is not None:
        out += ['\n== execve failures'] + [f'{c:>6} {k}' for k, c in execs.most_common() if k[1] != 'ok'][:60]
        out += [f'\nexecve ok: {sum(c for k, c in execs.items() if k[1] == "ok")}',
                '\n== failed opens under /dev /sys /proc /apex /linkerconfig /data /metadata'] + \
            [f'{c:>6} {k}' for k, c in opens.most_common(100)]
        out += ['\n== failed calls (comm, call, errno, args)'] + [f'{c:>6} {k}' for k, c in fails.most_common(200)]
    print('\n'.join(out))


if __name__ == '__main__':
    main()
