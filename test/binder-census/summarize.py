#!/usr/bin/env python3
"""Summarize a binder census: strace (-f -yy), ftrace binder events, bpftrace syscall counts.

usage: summarize.py strace TRACE            > strace-summary.txt
       summarize.py ftrace TRACE            > ftrace-summary.txt
       summarize.py bpf MAP CGIDS UNISTD_H  > syscalls-summary.txt
       summarize.py runsc LOGDIR            > runsc-summary.txt
       summarize.py bpfbinder MAP NAMES     > binder-summary.txt   (NAMES: "name value" lines)
"""
import collections
import glob
import gzip
import re
import sys


def opener(path):
    return gzip.open(path, 'rt', errors='replace') if path.endswith('.gz') else open(path, errors='replace')


def top(counter, n=400):
    return '\n'.join(f'{c:>9} {k}' for k, c in counter.most_common(n))


LINE = re.compile(r'^(\d+)\s+\S+\s+(.*)$')
CALL = re.compile(r'^(\w+)\((.*)\)\s+=\s+(-?\w+|\?)(?:\s+(E[A-Z0-9]+))?')
NUM = re.compile(r'\d+')


def strace_calls(path):
    pending = {}
    for raw in opener(path):
        m = LINE.match(raw.rstrip('\n'))
        if not m:
            continue
        pid, rest = m.groups()
        if rest.endswith('<unfinished ...>'):
            pending[pid] = rest[: -len('<unfinished ...>')].rstrip()
            continue
        r = re.match(r'^<\.\.\. (\w+) resumed>(.*)$', rest)
        if r:
            rest = pending.pop(pid, r.group(1) + '(') + r.group(2)
        c = CALL.match(rest)
        if c:
            yield pid, c.group(1), c.group(2), c.group(3), c.group(4)
        elif rest.startswith('+++') or rest.startswith('---'):
            continue


def split_args(s):
    out, depth, cur, q = [], 0, '', False
    for ch in s:
        if ch == '"' and not cur.endswith('\\'):
            q = not q
        if not q:
            if ch in '[{(':
                depth += 1
            elif ch in ']})':
                depth -= 1
            elif ch == ',' and depth == 0:
                out.append(cur.strip())
                cur = ''
                continue
        cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def fdpath(arg):
    m = re.search(r'<(.*)>$', arg)
    return m.group(1) if m else arg


def norm(p):
    return NUM.sub('N', p)


def strace(path):
    calls, errs, execs = collections.Counter(), collections.Counter(), collections.Counter()
    ioctls, opens, detail, socks = collections.Counter(), collections.Counter(), collections.Counter(), collections.Counter()
    samples = {}
    DETAIL = {'mount', 'umount2', 'mknodat', 'mknod', 'pivot_root', 'chroot', 'unshare', 'setns', 'prctl', 'keyctl',
              'bpf', 'perf_event_open', 'userfaultfd', 'memfd_create', 'finit_module', 'init_module', 'reboot',
              'personality', 'seccomp', 'setxattr', 'lsetxattr', 'fsetxattr', 'capset', 'sched_setscheduler',
              'sched_setattr', 'ioprio_set', 'process_madvise', 'pidfd_open', 'io_uring_setup', 'swapon',
              'fanotify_init', 'inotify_init1', 'quotactl', 'syslog', 'add_key', 'request_key', 'mlockall',
              'setrlimit', 'prlimit64', 'fsopen', 'fsmount', 'move_mount', 'open_tree', 'mount_setattr', 'clone3',
              'sethostname', 'setdomainname', 'settimeofday', 'clock_settime', 'adjtimex', 'ptrace', 'kcmp',
              'process_vm_readv', 'name_to_handle_at', 'open_by_handle_at', 'landlock_create_ruleset'}
    for pid, name, args, ret, err in strace_calls(path):
        calls[name] += 1
        if err:
            errs[(name, err)] += 1
            samples.setdefault((name, err), args[:200])
        a = split_args(args)
        if name == 'execve' and a:
            execs[a[0]] += 1
        elif name == 'ioctl' and len(a) >= 2:
            ioctls[(norm(fdpath(a[0])), a[1], err or 'ok')] += 1
        elif name in ('openat', 'open') and len(a) >= 2:
            p = a[1] if name == 'openat' else a[0]
            p = p.strip('"')
            if p.startswith(('/dev', '/proc', '/sys', '/config', '/acct', '/apex', '/metadata', '/linkerconfig')):
                opens[(norm(p), err or 'ok')] += 1
        elif name in ('socket', 'socketpair'):
            socks[(name, ', '.join(a[:3]), err or 'ok')] += 1
        elif name == 'bind' and a and 'NETLINK' in args:
            socks[('bind', re.sub(r'nl_pid=\d+', 'nl_pid=N', ', '.join(a[1:2])), err or 'ok')] += 1
        if name in DETAIL:
            key = args if name != 'clone3' else re.sub(r'0x[0-9a-f]+', 'X', args)
            detail[(name, norm(key[:220]), err or 'ok')] += 1
    out = ['== traced system calls (excluded: see runc-strace)', top(calls),
           '\n== failing calls (syscall, errno) with first args', '\n'.join(
               f'{c:>9} {k[0]} {k[1]}  {samples[k]}' for k, c in errs.most_common(300)),
           '\n== ioctl (fd path, request, result)', top(ioctls),
           '\n== opens under /dev /proc /sys /config /acct /apex ... (digits as N)', top(opens, 1500),
           '\n== sockets', top(socks),
           '\n== privileged / unusual calls', top(detail, 1500),
           '\n== execve', top(execs, 300)]
    print('\n'.join(out))


def ftrace(path):
    events, cmds, ioc, flags = collections.Counter(), collections.Counter(), collections.Counter(), collections.Counter()
    ev = re.compile(r':\s+(binder_\w+):\s*(.*)$')
    for line in opener(path):
        m = ev.search(line)
        if not m:
            continue
        name, rest = m.groups()
        events[name] += 1
        if name in ('binder_command', 'binder_return'):
            cmds[(name, rest.split()[-1])] += 1
        elif name == 'binder_ioctl':
            ioc[rest.split()[0]] += 1
        elif name == 'binder_transaction':
            f = re.search(r'reply=(\d+) flags=(0x[0-9a-f]+)', rest)
            if f:
                flags[f'reply={f.group(1)} flags={f.group(2)}'] += 1
        elif name == 'binder_transaction_alloc_buf':
            x = re.search(r'extra_buffers_size=(\d+)', rest)
            o = re.search(r'offsets_size=(\d+)', rest)
            flags['alloc extra_buffers>0 (scatter-gather, BINDER_TYPE_PTR)' if x and x.group(1) != '0' else 'alloc no sg'] += 1
            flags['alloc with objects (offsets_size>0)' if o and o.group(1) != '0' else 'alloc no objects'] += 1
    print('== events\n' + top(events) + '\n\n== BC/BR commands\n' + top(cmds) +
          '\n\n== ioctl cmd (hex)\n' + top(ioc) + '\n\n== transaction flags / buffers\n' + top(flags))


def bpf(path, cgids_path, unistd):
    names = {}
    for line in open(unistd):
        m = re.match(r'#define __NR_(\w+)\s+(\d+)', line)
        if m:
            names[int(m.group(2))] = m.group(1)
    cg = set()
    for line in open(cgids_path):
        if line.split():
            cg.add(line.split()[0])
    total, percomm = collections.Counter(), collections.Counter()
    for line in open(path, errors='replace'):
        m = re.match(r'@\[(\d+), (.*), (\d+)\]: (\d+)', line)
        if not m or m.group(1) not in cg:
            continue
        nr, c = int(m.group(3)), int(m.group(4))
        total[names.get(nr, str(nr))] += c
        percomm[(m.group(2), names.get(nr, str(nr)))] += c
    print('== system calls of the container (all, from bpftrace)\n' + top(total, 1000) +
          '\n\n== per comm (top 400)\n' + top(percomm))


def runsc(logdir):
    unsup, errs, panics = collections.Counter(), collections.Counter(), []
    for f in glob.glob(logdir + '/**/*', recursive=True):
        try:
            fh = opener(f)
            for line in fh:
                if re.search(r'[Uu]nsupported|not supported|[Uu]nimplemented', line):
                    unsup[re.sub(r'^[^\]]*\]\s*', '', NUM.sub('N', line.strip()))[:240]] += 1
                m = re.search(r' X (\w+)\((.*)\) = -1 errno=(\d+) \(([^)]*)\)', line)
                if m:
                    first = m.group(2).split(',')[0][:80] if m.group(1) in ('ioctl', 'mount', 'openat', 'socket') else ''
                    if m.group(1) == 'openat':
                        first = m.group(2).split(',')[1][:100] if ',' in m.group(2) else first
                    if m.group(1) in ('ioctl', 'mount'):
                        first = ','.join(m.group(2).split(',')[:3])[:160]
                    errs[(m.group(1), m.group(4), NUM.sub('N', first))] += 1
                if 'panic' in line or 'FATAL' in line:
                    panics.append(line.strip()[:300])
        except (OSError, EOFError, UnicodeDecodeError):
            continue
    print('== unsupported / unimplemented\n' + top(unsup) + '\n\n== syscall errors (name, errno)\n' + top(errs) +
          '\n\n== panic / fatal lines\n' + '\n'.join(panics[:50]))


def bpfbinder(path, names_path):
    names = collections.defaultdict(dict)
    for line in open(names_path):
        p = line.split()
        if len(p) == 2:
            kind = p[0].split('_')[0]
            names[kind][int(p[1])] = p[0]
    kind = {'bc': 'BC', 'br': 'BR', 'ioctl': 'BINDER'}
    out = collections.defaultdict(collections.Counter)
    for line in open(path, errors='replace'):
        m = re.match(r'@(\w+)\[(.*)\]: (\d+)', line)
        if not m:
            continue
        mp, key, c = m.group(1), m.group(2), int(m.group(3))
        if mp in kind and key.lstrip('-').isdigit():
            key = names[kind[mp]].get(int(key) & 0xffffffff, hex(int(key) & 0xffffffff))
        elif mp == 'txn':
            r, o = key.split(', ')
            key = ('reply' if r != '0' else 'call') + (' oneway' if o != '0' else '')
        elif mp == 'sg':
            s, o = key.split(', ')
            key = ('sg buffers (BINDER_TYPE_PTR)' if s != '0' else 'no sg') + (', objects' if o != '0' else ', no objects')
        out[mp][key] += c
    for mp in ('ev', 'ioctl', 'bc', 'br', 'txn', 'sg'):
        print(f'== {mp}\n' + top(out[mp]) + '\n')


if __name__ == '__main__':
    mode = sys.argv[1]
    {'strace': lambda: strace(sys.argv[2]), 'ftrace': lambda: ftrace(sys.argv[2]),
     'bpf': lambda: bpf(sys.argv[2], sys.argv[3], sys.argv[4]), 'runsc': lambda: runsc(sys.argv[2]),
     'bpfbinder': lambda: bpfbinder(sys.argv[2], sys.argv[3])}[mode]()
