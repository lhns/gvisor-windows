#!/usr/bin/env python3
"""Builds the speed table (docs/results/1w-speed-table.md) from the SPEED, CPU and STARTUP lines the jobs print.
Usage: speed-table.py DIR   (DIR holds speed-*.txt, cpu-*.txt and startup-*.txt, in any subfolders)"""
import glob, os, re, statistics, sys

d = sys.argv[1]


def files(prefix):
    return sorted(glob.glob(os.path.join(d, "**", prefix + "-*.txt"), recursive=True))


def text(f):
    return open(f, encoding="utf-8", errors="replace").read()


rows = {}  # label -> name -> [v1 v2 v3], None for a failed run
for f in files("speed"):
    for l in text(f).splitlines():
        m = re.match(r"SPEED (\S+) (\S+) ([\w. ]+)$", l.strip())
        if m:
            rows.setdefault(m.group(1), {})[m.group(2)] = [None if x == "fail" else float(x) for x in m.group(3).split()]
cpus = {}
for f in files("cpu"):
    m = re.search(r"Model name:\s*(.*)", text(f))
    cpus[os.path.basename(f)[4:-4]] = (m.group(1) if m else text(f)).strip()
cpu_of = lambda label: cpus.get("linux" if label.startswith("linux") else "windows", "?")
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
        parts = [r.get(k) for k in ("files_create", "files_stat", "files_delete")]
        if not all(parts) or any(None in p for p in parts):
            return None
        return statistics.median(sum(x) for x in zip(*parts))
    v = r.get(name)
    return statistics.median(v) if v and None not in v else None


ref = "linux-native"
print("| workload (median of 3, seconds) | " + " | ".join("%s (%s)" % (head[l], cpu_of(l)) for l in order) + " |")
print("|---|" + "---|" * len(order))
for k, title in work:
    cells = []
    for l in order:
        v = med(l, k)
        base = med(ref, k) if ref in rows else None
        cells.append("fail" if v is None else "%.2f%s" % (v, " (%.1fx)" % (v / base) if base and l != ref and not title.startswith("  ") else ""))
    print("| %s | %s |" % (title, " | ".join(cells)))
print("\nThe factor in brackets is the time over Linux native. Windows and Linux ran on different runners (CPU model in each header), so it is rough.\n")
print("Start-up split (patching is the sum of the platform's `winstub text:` counters over all address spaces, not wall time; GVISOR_PROFSTATS was on):")
for f in files("startup"):
    for l in text(f).splitlines():
        if l.startswith("STARTUP") or l.startswith("    PROFSTATS"):
            print("    " + l.rstrip())
