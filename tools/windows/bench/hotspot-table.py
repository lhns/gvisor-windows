#!/usr/bin/env python3
"""Tables of the hotspot job of windows-profile (docs/results/3zf-run-hotspot.md) from its downloaded artifacts.

Usage: hotspot-table.py <dir>   (the results-hotspot-* artifacts, searched recursively)

- Flushes: the sync syscalls of one measured `podman run --rm alpine true` by file, per leg. Windows and Linux runsc legs
  come from runsc --strace (" E fdatasync(0x7 /path)" records, the last three bursts), the native Linux legs
  from strace -f -y. Store paths are normalised (64-hex ids, graphroot, runroot, libpod tmp dir).
- The PROFSTATS of each Windows session: guest sync syscalls against the host flushes, and the text cache counters.
- The HOTSPOT lines (wall times) and the events of the phase run.
"""
import collections
import glob
import os
import re
import statistics
import sys

SYNCS = ('fsync', 'fdatasync', 'sync_file_range', 'syncfs', 'sync', 'msync')


def norm(p):
    p = re.sub(r'[0-9a-f]{64}', '<id>', p)
    p = re.sub(r' \(deleted\)$', '', p)
    p = re.sub(r'(/\.tmp-[^/]*?)[.=]?\d{6,}$', r'\1*', p)   # (random suffixes of temporary files)
    m = re.search(r'containers/storage(/.*)?$', p)
    if m:
        return ('<run>' if p.startswith('/run') else '<graph>') + (m.group(1) or '')
    m = re.match(r'^/run/(?:user/\d+/)?libpod(?:/tmp)?(/.*)?$', p)
    if m:
        return '<tmp>' + (m.group(1) or '')
    return p


def where(p, gvisor):
    """The mount a guest path is on in the engine (start-engine.ps1 / engine-runsc.sh)."""
    if not gvisor:
        return ''
    if p.startswith('<graph>') or p.startswith('/var/lib/containers'):
        return 'host folder'
    if p.startswith(('<run>', '<tmp>', '/run', '/tmp', '/var/tmp', '/dev')):
        return 'tmpfs'
    return 'root overlay (memory)'


GV = re.compile(r' E (' + '|'.join(SYNCS) + r')\((?:0x[0-9a-f]+ ([^,)]*))?')
ST = re.compile(r'^\d+\s+(' + '|'.join(SYNCS) + r')\((?:\d+<([^>]*)>)?')


TS = re.compile(r'^[IWED]\d{4} (\d\d):(\d\d):(\d\d\.\d+)')


def gvisor_runs(frames):
    """Per measured run, Counter of (syscall, path), from the runsc logs next to the frames file. The runs are the last
    three bursts of strace records (more than 2.5 s apart: the script sleeps 3 s after each run); the byte sizes in the
    frames file are not used, as Windows reports stale sizes for files runsc holds open."""
    base = os.path.dirname(frames)
    label = os.path.basename(frames)[:-len('.frames')]
    logs = base
    for cand in (os.path.join(base, 'logs-' + label.replace('hotspot-', '')), os.path.join(base, 'logs-runsc')):
        if os.path.isdir(cand):
            logs = cand
            break
    recs = []
    for f in glob.glob(os.path.join(logs, '*')):
        for l in open(f, encoding='utf-8', errors='replace'):
            m, t = GV.search(l), TS.match(l)
            if m and t:
                recs.append((int(t.group(1)) * 3600 + int(t.group(2)) * 60 + float(t.group(3)), m.group(1), norm(m.group(2) or '')))
    recs.sort()
    groups, last = [], None
    for t, sc, path in recs:
        if last is None or t - last > 2.5:
            groups.append(collections.Counter())
        groups[-1][(sc, path)] += 1
        last = t
    return label, groups[-3:]


def strace_run(f):
    c = collections.Counter()
    for l in open(f, encoding='utf-8', errors='replace'):
        if 'resumed>' in l:
            continue
        m = ST.match(l)
        if m:
            c[(m.group(1), norm(m.group(2) or ''))] += 1
    return c


def main(d):
    legs = collections.OrderedDict()   # label -> (list of Counters, gvisor?)
    for f in sorted(glob.glob(os.path.join(d, '**', '*.frames'), recursive=True)):
        label, runs = gvisor_runs(f)
        legs[label.replace('hotspot-', '')] = (runs, True)
    for f in sorted(glob.glob(os.path.join(d, '**', 'strace-*.txt'), recursive=True)):
        legs[os.path.basename(f)[len('strace-'):-4]] = ([strace_run(f)], False)
    keys = sorted({k for runs, _ in legs.values() for r in runs for k in r})
    print('## Sync syscalls of one `podman run --rm alpine true` (after a warm-up), by file\n')
    print('Windows and runsc legs: three measured runs (a/b/c); native legs: one.\n')
    print('| syscall | path | mount (gVisor legs) | ' + ' | '.join(legs) + ' |')
    print('|---|---|---|' + '---|' * len(legs))
    gv = any(g for _, g in legs.values())
    for k in keys:
        cells = []
        for runs, _ in legs.values():
            cells.append('/'.join(str(r.get(k, 0)) for r in runs))
        print(f'| {k[0]} | `{k[1]}` | {where(k[1], gv)} | ' + ' | '.join(cells) + ' |')
    print('| **all** | | | ' + ' | '.join('/'.join(str(sum(r.values())) for r in runs) for runs, _ in legs.values()) + ' |')
    print()
    for f in sorted(glob.glob(os.path.join(d, '**', '*-version.txt'), recursive=True)):
        print(f'- {os.path.basename(f)}: ' + ' '.join(open(f).read().split()))
    for f in glob.glob(os.path.join(d, '**', 'exit-codes.txt'), recursive=True):
        bad = [l.strip() for l in open(f) if l.split()[1:2] != ['0']]
        print('- Linux podman runs: ' + ('all exit 0' if not bad else 'FAILED (that leg is void): ' + '; '.join(bad)))
    print()

    print('## PROFSTATS per Windows session\n')
    want = re.compile(r'^PROFSTATS (?:(fdatasync|fsync|sync_file_range|syncfs|msync|execve)\s+(\d+)\s+([\d.]+)'
                      r'|key (winhost (?:NtFlushBuffersFileEx|FlushFileBuffers).*?|winstub text cache: reset.*?|winstub text cache stored.*?|winstub text: .*?)\s+(\d+)\s+([\d.]+) ms$)')
    for f in sorted(glob.glob(os.path.join(d, '**', '*.profstats'), recursive=True)):
        print(f'### {os.path.basename(f)[len("hotspot-"):-len(".profstats")]}\n')
        print('| counter | count | ms |')
        print('|---|---|---|')
        for l in open(f, encoding='utf-8', errors='replace'):
            m = want.match(l.strip())
            if m:
                name = m.group(1) or m.group(4).strip()
                n, ms = (m.group(2), m.group(3)) if m.group(1) else (m.group(5), m.group(6))
                print(f'| {name} | {n} | {ms} |')
        print()

    for f in sorted(glob.glob(os.path.join(d, '**', 'hotspot-*-wal.txt'), recursive=True)):
        print(f'## SQLite on the host folder, {os.path.basename(f)}\n')
        print('```')
        print(open(f, encoding='utf-8', errors='replace').read().strip())
        print('```\n')
    print('## Wall times (HOTSPOT lines)\n')
    print('| leg | name | values | median |')
    print('|---|---|---|---|')
    for f in sorted(glob.glob(os.path.join(d, '**', 'hotspot-*.txt'), recursive=True)):
        if f.endswith(('-debug.txt', '-events.txt')):
            continue
        for l in open(f, encoding='utf-8', errors='replace'):
            p = l.split()
            if len(p) < 4 or p[0] != 'HOTSPOT':
                continue
            vals = p[3:]
            nums = [float(v) for v in vals if re.fullmatch(r'[\d.]+', v)]
            med = f'{statistics.median(nums):.2f}' if nums else ''
            print(f'| {p[1]} | {p[2]} | {" ".join(vals)} | {med} |')
    print()
    for f in sorted(glob.glob(os.path.join(d, '**', 'hotspot-*-events.txt'), recursive=True)):
        print(f'### events of the debug run, {os.path.basename(f)}\n')
        ev = []
        for l in open(f, encoding='utf-8', errors='replace'):
            p = l.split()
            if len(p) >= 3 and p[0].isdigit():
                ev.append((int(p[0]), p[1], p[2]))
        ev = [e for e in ev if e[1] == 'container']
        # (--since takes whole seconds: earlier containers show up too; the debug run is the last create on)
        creates = [i for i, e in enumerate(ev) if e[2] == 'create']
        ev = ev[creates[-1]:] if creates else []
        if ev:
            t0 = ev[0][0]
            print('| event | ms after create |')
            print('|---|---|')
            for t, _, s in ev:
                print(f'| {s} | {(t - t0) / 1e6:.0f} |')
        print()


if __name__ == '__main__':
    main(sys.argv[1])
