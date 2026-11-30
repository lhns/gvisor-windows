#!/usr/bin/env python3
"""Summarises a javaprof run (docs/results/3a-java-speed-diagnosis.md): per mode and step the guest time and the
GVISOR_PROFSTATS counters (debug events by kind, Sentry faults, switches, syscalls), each as count and total ms.
Usage: table.py <results-javaprof-windows dir> [<results-javaprof-linux dir>]"""
import collections, glob, os, re, statistics, sys

KEY = re.compile(r'^PROFSTATS key (.+?)\s+(\d+)\s+([\d.]+) ms$')
SW = re.compile(r'^PROFSTATS switch (\S+)\s+(\d+) returns,\s+([\d.]+) ms')
SYS = re.compile(r'^PROFSTATS (\S+)\s+(\d+)\s+([\d.]+)\s+([\d.]+)$')
TOT = re.compile(r'^PROFSTATS syscalls: (\d+) calls, ([\d.]+) ms')


def read(path):
    rows = collections.OrderedDict()
    for line in open(path, encoding='utf-8', errors='replace'):
        line = line.rstrip()
        for rx, pre in ((KEY, ''), (SW, 'switch '), (TOT, None), (SYS, 'syscall ')):
            m = rx.match(line)
            if not m:
                continue
            if pre is None:
                rows['syscalls (all)'] = (int(m[1]), float(m[2]))
            else:
                rows[pre + m[1]] = (int(m[2]), float(m[3]))
            break
    return rows


def main():
    win = sys.argv[1]
    results = {}
    for line in open(os.path.join(win, 'jp-windows.txt'), encoding='utf-8'):
        p = line.split()
        if p[0] == 'JP':
            results.setdefault((p[1], p[2]), []).append(' '.join(p[3:]))
    print('## Guest time per step (ms; wall of the whole runsc run in brackets)\n')
    modes = sorted({m for m, _ in results}, key=['native', 'rewrite', 'rewrite-fxsave'].index)
    steps = list(dict.fromkeys(s for _, s in results))
    lin = {}
    if len(sys.argv) > 2:
        for line in open(os.path.join(sys.argv[2], 'jp-linux.txt'), encoding='utf-8'):
            p = line.split()
            if p and p[0] == 'JP' and p[3].isdigit():
                lin.setdefault((p[1], p[2]), []).append(int(p[3]))
    cols = modes + sorted({r for r, _ in lin})
    print('| step | ' + ' | '.join(cols) + ' |')
    print('|---' * (len(cols) + 1) + '|')
    for s in steps:
        cells = [', '.join(results.get((m, s), ['-'])) for m in modes]
        cells += [str(statistics.median(lin[(r, s)])) if (r, s) in lin else '-' for r in cols[len(modes):]]
        print(f'| {s} | ' + ' | '.join(cells) + ' |')
    for m in modes:
        for f in sorted(glob.glob(os.path.join(win, m, '*.err'))):
            rows = read(f)
            if not rows:
                continue
            print(f'\n## {m} {os.path.basename(f)[:-4]}\n')
            print('| counter | n | ms |')
            print('|---|---|---|')
            for k, (n, ms) in rows.items():
                if k.startswith('syscall ') and ms < 50 and n < 20000:
                    continue
                if k.startswith('winstub text') or k.startswith('winstub %fs site') or k.startswith('winstub syscall site'):
                    if ms < 50:
                        continue
                print(f'| {k} | {n} | {ms:.0f} |')


main()
