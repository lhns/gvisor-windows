#!/usr/bin/env python3
"""References of the merge gate's runner check (stage2-check.py WIN_CPU_REF): the Windows baseline's CPU loop per CPU
model, from the appspeed-table logs of windows-profile runs (gh run view --log --job <appspeed-table job> > log-<run>.txt).
Prints each run's model and CPU loop, then per model the count, median, min and max and the largest ratio to the median.
Usage: winrunner.py [--compare stage2-check.py] LOG...   (the base-native column of merge runs, native of release runs)
--compare: also compare each model's median with WIN_CPU_REF there; exit 1 if one differs by more than 5 %, or a
reference has no runs."""
import collections, re, statistics, sys

args = sys.argv[1:]
compare = None
if args[:1] == ["--compare"]:
    compare, args = args[1], args[2:]
by = collections.defaultdict(list)
for f in args:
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
if compare:
    src = open(compare, encoding="utf-8").read()
    block = re.search(r"WIN_CPU_REF = \{(.*?)\}", src, re.S).group(1)
    refs = {k: float(v) for k, v in re.findall(r'"([^"]+)": ([\d.]+)', block)}
    bad = 0
    print()
    for k, ref in sorted(refs.items()):
        if k not in by:
            print("%s: reference %.2f s, no runs in these logs" % (k, ref))
            bad += 1
            continue
        med = statistics.median(by[k])
        off = abs(med / ref - 1)
        print("%s: reference %.2f s, median %.2f s (%+.1f %%)%s" % (k, ref, med, 100 * (med / ref - 1), "  DIFFERS" if off > 0.05 else ""))
        bad += off > 0.05
    for k in sorted(set(by) - set(refs)):
        print("%s: %d runs, no reference (falls back to the Windows/Linux ratio)" % (k, len(by[k])))
    sys.exit(1 if bad else 0)
