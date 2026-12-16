#!/usr/bin/env python3
"""Tables of the appstart job of windows-profile from its downloaded artifacts.

Usage: appstart-table.py <dir>   (the results-appstart-* artifacts, searched recursively)

- The APPSTART lines (times) of every session, Windows and Linux.
- Per Windows session and step: what the step cost, as the difference of consecutive memdumps (GVISOR_PROFSTATS counters
  are cumulative): wall time, Sentry (runsc.exe) and stub CPU from the 2 s samples, the switch outcomes, the syscalls and
  the profkeys counters (debug events by class, %fs, text patching, lazy pages, host file calls) by time.
"""
import collections
import glob
import os
import re
import sys

SYS = re.compile(r'^PROFSTATS (\S+)\s+(\d+)\s+([\d.]+)\s+[\d.]+$')
KEY = re.compile(r'^PROFSTATS key (.+?)\s+(\d+)\s+([\d.]+) ms$')
SW = re.compile(r'^PROFSTATS switch (\S+)\s+(\d+) returns,\s+([\d.]+) ms')


def counters(path):
    c = {}
    for l in open(path, encoding='utf-8', errors='replace'):
        l = l.rstrip()
        for kind, rx in (('key', KEY), ('switch', SW), ('sys', SYS)):
            m = rx.match(l)
            if m:
                if not (kind == 'sys' and m.group(1) in ('syscall', 'key', 'switch')):
                    c[(kind, m.group(1).strip())] = (int(m.group(2)), float(m.group(3)))
                break
    return c


def cpu_at(samples, t):
    """The last CPU sample at or before t."""
    best = None
    for s in samples:
        if s['t'] <= t:
            best = s
    return best


def session(base, label, out):
    marks = []
    mf = os.path.join(base, 'as-%s.marks' % label)
    if os.path.exists(mf):
        for l in open(mf):
            p = l.split()
            if len(p) == 4:
                marks.append((float(p[1]), p[2], p[3]))
    samples = []
    cf = os.path.join(base, 'appstart-%s.cpu' % label)
    if os.path.exists(cf):
        for l in open(cf):
            p = l.split()
            if len(p) >= 14 and p[0] == 'CPU':
                d = dict(zip(p[2::2], p[3::2]))
                samples.append({'t': float(p[1]), 'sentry': float(d['runsc_user']) + float(d['runsc_kernel']),
                                'stubs': float(d['stubs_user']) + float(d['stubs_kernel']), 'stubk': float(d['stubs_kernel']),
                                'n': int(d['stubs']), 'th': int(d['stub_threads'])})
    out.append('\n## %s\n' % label)
    prev, pt, pname = {}, None, 'engine start'
    for t, nn, step in marks:
        f = os.path.join(base, 'as-%s-%s-%s.txt' % (label, nn, step))
        if not os.path.exists(f):
            continue
        cur = counters(f)
        d = {k: (v[0] - prev.get(k, (0, 0))[0], v[1] - prev.get(k, (0, 0))[1]) for k, v in cur.items()}
        d = {k: v for k, v in d.items() if v[0] or v[1] > 0.05}
        wall = '' if pt is None else '%.1f s' % (t - pt)
        cpu = ''
        a, b = (cpu_at(samples, pt) if pt else None), cpu_at(samples, t)
        if a and b:
            cpu = '; Sentry CPU %.1f s, stub CPU %.1f s (kernel %.1f; live stubs %d, threads %d at the end; stubs that exited are not counted)' % (
                b['sentry'] - a['sentry'], b['stubs'] - a['stubs'], b['stubk'] - a['stubk'], b['n'], b['th'])
        out.append('### %s → %s (%s%s)\n' % (pname, step, wall, cpu))
        for kind, title, top in (('switch', 'switch outcome', 10), ('sys', 'syscall', 12), ('key', 'key', 30)):
            rows = sorted(((v[1], v[0], k[1]) for k, v in d.items() if k[0] == kind), reverse=True)[:top]
            if rows:
                out.append('| %s | n | ms |\n|---|---|---|' % title)
                out.extend('| %s | %d | %.1f |' % (name, n, ms) for ms, n, name in rows)
                out.append('')
        prev, pt, pname = cur, t, step


def main():
    root = sys.argv[1]
    vals = collections.OrderedDict()
    labels = []
    for f in sorted(glob.glob(os.path.join(root, '**', 'appstart-*.txt'), recursive=True)):
        for l in open(f, encoding='utf-8', errors='replace'):
            p = l.split(None, 3)
            if len(p) >= 3 and p[0] == 'APPSTART':
                if p[1] not in labels:
                    labels.append(p[1])
                vals.setdefault(p[2], {})[p[1]] = p[3].strip() if len(p) > 3 else ''
    out = ['# appstart\n', '| name | ' + ' | '.join(labels) + ' |', '|---|' + '---|' * len(labels)]
    for name, by in vals.items():
        out.append('| %s | %s |' % (name, ' | '.join(by.get(l, '') for l in labels)))
    for mf in sorted(glob.glob(os.path.join(root, '**', 'as-*.marks'), recursive=True)):
        session(os.path.dirname(mf), os.path.basename(mf)[3:-len('.marks')], out)
    print('\n'.join(out))


if __name__ == '__main__':
    main()
