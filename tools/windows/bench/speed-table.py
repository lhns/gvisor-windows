#!/usr/bin/env python3
"""Builds the speed table (docs/results/1w-speed-table.md) from the SPEED, CPU and STARTUP lines the jobs print.
Usage: speed-table.py DIR   (DIR holds speed-*.txt, cpu-*.txt and startup-*.txt, in any subfolders)"""
import glob, os, re, statistics, sys

d = sys.argv[1]


def files(prefix):
    return sorted(glob.glob(os.path.join(d, "**", prefix + "-*.txt"), recursive=True))


rows = {}  # label -> name -> [v1 v2 v3]
for f in files("speed"):
    for l in open(f, encoding="utf-8", errors="replace"):
        m = re.match(r"SPEED (\S+) (\S+) ([\d. ]+)$", l.strip())
        if m:
            rows.setdefault(m.group(1), {})[m.group(2)] = [float(x) for x in m.group(3).split()]
order = [l for l in ("native", "rewrite", "rewrite-fxsave", "linux-runsc", "linux-native") if l in rows]
head = {"native": "Windows native", "rewrite": "Windows rewrite", "rewrite-fxsave": "Windows rewrite-fxsave",
        "linux-runsc": "Linux runsc (systrap)", "linux-native": "Linux native"}
work = [("forkexec_1000", "fork+exec, 1000 x /bin/true"), ("files_total", "20k small files: create+stat+delete"),
        ("files_create", "  create"), ("files_stat", "  stat"), ("files_delete", "  delete"),
        ("cpu_loop", "CPU loop (awk, 30M iterations)"), ("pull", "image pull (debian 12 slim)"),
        ("build", "apt build (apt-get update + install)")]


def med(label, name):
    r = rows[label]
    if name == "files_total":
        if not all(k in r for k in ("files_create", "files_stat", "files_delete")):
            return None
        return statistics.median(sum(x) for x in zip(r["files_create"], r["files_stat"], r["files_delete"]))
    return statistics.median(r[name]) if name in r else None


ref = "linux-native"
print("| workload (median of 3, seconds) | " + " | ".join(head[l] for l in order) + " |")
print("|---|" + "---|" * len(order))
for k, title in work:
    cells = []
    for l in order:
        v = med(l, k)
        base = med(ref, k) if ref in rows else None
        cells.append("n/a" if v is None else "%.2f%s" % (v, " (%.1fx)" % (v / base) if base and l != ref and not title.startswith("  ") else ""))
    print("| %s | %s |" % (title, " | ".join(cells)))
print("\nThe factor in brackets is the time over Linux native; the Windows and Linux columns ran on different runners, so it is rough.\n")
print("CPUs:")
for f in files("cpu"):
    print("- " + os.path.basename(f)[4:-4] + ": " + open(f, encoding="utf-8", errors="replace").read().strip().replace("\n", "; "))
print("\nStart-up split:")
for f in files("startup"):
    for l in open(f, encoding="utf-8", errors="replace"):
        if l.startswith("STARTUP"):
            print("    " + l.rstrip())
