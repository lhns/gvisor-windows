#!/usr/bin/env python3
"""References of the merge gate's runner check (stage2-check.py WIN_CPU_REF): the Windows baseline's CPU loop per CPU
model, from the appspeed-table logs of windows-profile runs (gh run view --log --job <appspeed-table job> > log-<run>.txt).
Prints each run's model and CPU loop, then per model the count, median, min and max and the largest ratio to the median.
Usage: winrunner.py LOG...   (the base-native column of merge runs, native of release runs)"""
import collections, re, statistics, sys

by = collections.defaultdict(list)
for f in sys.argv[1:]:
    t = re.sub(r"^.*?Z ", "", open(f, encoding="utf-8", errors="replace").read(), flags=re.M)
    m = re.search(r"Runner CPUs: linux: [^;]+; windows: (.+)", t)
    cl = re.search(r"\| CPU loop: python, 80M iterations \(s\) \| [\d.]+ \| (.*)\|", t)
    hdr = re.search(r"\| workload \(median of 3\) \| Linux runsc \|(.*)\|", t)
    if not (m and cl and hdr):
        continue
    model = re.sub(r"\s+", " ", re.sub(r"\(\d+ logical CPUs\)", "", m.group(1))).strip().upper()
    vals = {}
    for c, cell in zip((c.strip() for c in hdr.group(1).split("|")), (c.strip() for c in cl.group(1).split("|"))):
        v = re.match(r"([\d.]+) s", cell)
        if v:
            vals[c] = float(v.group(1))
    loop = vals.get("Windows base-native") or vals.get("Windows native")
    if loop:
        by[model].append(loop)
        print("%s | %s | %.2f" % (f, model, loop))
print()
for k, v in sorted(by.items()):
    med = statistics.median(v)
    print("%s: n=%d median %.2f s, min %.2f, max %.2f, largest ratio to the median %.2f" % (k, len(v), med, min(v), max(v), max(x / med for x in v)))
