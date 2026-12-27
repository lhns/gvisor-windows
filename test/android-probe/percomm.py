#!/usr/bin/env python3
"""Extract the strace lines of the boot services that matter next (by comm) from
the runsc boot log into DIR/<comm>.txt, capped at 60 MB each.
usage: percomm.py BOOTLOG DIR"""
import os, re, sys
COMMS = ('netd', 'logd', 'logcat', 'zygote', 'system_server', 'app_process', 'surfaceflinger')
CAP = 60_000_000
LINE = re.compile(r'\] (\S+) [EX] ')
os.makedirs(sys.argv[2], exist_ok=True)
outs, size = {}, {}
for line in open(sys.argv[1], errors='replace'):
    m = LINE.search(line)
    if not m:
        continue
    comm = next((c for c in COMMS if m.group(1).startswith(c)), None)
    if not comm or size.get(comm, 0) > CAP:
        continue
    if comm not in outs:
        outs[comm] = open(os.path.join(sys.argv[2], comm + '.txt'), 'w')
    outs[comm].write(line)
    size[comm] = size.get(comm, 0) + len(line)
print({c: size[c] for c in size})
