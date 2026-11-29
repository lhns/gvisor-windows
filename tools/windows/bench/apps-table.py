#!/usr/bin/env python3
"""Builds the app speed table (docs/results/1z-app-speed.md) from the SPEED and CPU lines of the appspeed jobs.
Usage: apps-table.py DIR   (DIR holds speed-*.txt and cpu-*.txt, in any subfolders)"""
import glob, os, re, statistics, sys

d = sys.argv[1]
files = lambda p: sorted(glob.glob(os.path.join(d, "**", p + "-*.txt"), recursive=True))
text = lambda f: open(f, encoding="utf-8", errors="replace").read()
rows = {}
for f in files("speed"):
    for l in text(f).splitlines():
        m = re.match(r"SPEED (\S+) (\S+)((?: [\w.]+)+)$", l.strip())
        if m:
            rows.setdefault(m.group(1), {})[m.group(2)] = [None if x == "fail" else float(x) for x in m.group(3).split()]
cpus = {}
for f in files("cpu"):
    m = re.search(r"Model name:\s*(.*)", text(f))
    cpus[os.path.basename(f)[4:-4]] = (m.group(1) if m else text(f)).strip()
cpu_of = lambda l: cpus.get("linux" if l.startswith("linux") else "windows", "?")
order = [l for l in ("v030", "native", "rewrite", "rewrite-fxsave", "linux-runsc", "linux-native") if l in rows]
head = {"v030": "Windows v0.3.0 (default mode)", "native": "Windows native", "rewrite": "Windows rewrite",
        "rewrite-fxsave": "Windows rewrite-fxsave", "linux-runsc": "Linux runsc (systrap)", "linux-native": "Linux native"}
# (key, title, higher is better)
work = [("pgready_wall", "postgres: container start to pg_isready, host wall (s)", 0), ("pg_start", "postgres: initdb + start until pg_isready (s)", 0), ("pgbench_init", "postgres: pgbench -i -s 5 (s)", 0),
        ("pgbench_tps_ro", "postgres: pgbench -S -c 4 -T 20, read-only (tps)", 1),
        ("pgbench_tps", "postgres: pgbench -c 4 -T 20, TPC-B (tps)", 1),
        ("pgbench_tps_async", "postgres: TPC-B, synchronous_commit=off (tps)", 1),
        ("fsync_fdatasync", "postgres: pg_test_fsync fdatasync (ops/s)", 1), ("fsync_fsync", "postgres: pg_test_fsync fsync (ops/s)", 1),
        ("postgres_wall", "postgres: whole `run` on the host, start to exit (s)", 0), ("java_version", "java -version (s)", 0),
        ("javac", "javac of the test program (s)", 0), ("java_run", "java: 8 threads LongStream + 2M HashMap ops (s)", 0),
        ("node_start", "node -e 0 (s)", 0), ("node_loop", "node: 1e8-iteration loop (s)", 0),
        ("python_start", "python -c pass (s)", 0), ("python_work", "python: sqlite 200k rows + sha256 10 MB (s)", 0),
        ("redis_set", "redis-benchmark SET (req/s)", 1), ("redis_get", "redis-benchmark GET (req/s)", 1)]


def med(l, k):
    v = rows[l].get(k)
    return statistics.median(v) if v and len(v) >= 3 and None not in v else None


ref = "linux-native"
print("| workload (median of 3) | " + " | ".join("%s (%s)" % (head[l], cpu_of(l)) for l in order) + " |")
print("|---|" + "---|" * len(order))
for k, title, hib in work:
    base = med(ref, k) if ref in rows else None
    cells = []
    for l in order:
        v = med(l, k)
        if v is None:
            cells.append("fail")
            continue
        f = ""
        if base and l != ref and v:
            f = " (%.1fx)" % ((base / v) if hib else (v / base))
        cells.append(("%.0f" if hib else "%.2f") % v + f)
    print("| %s | %s |" % (title, " | ".join(cells)))
print("\nThe factor in brackets is how many times slower than Linux native (for rates: native over the value). Windows and Linux ran on different runners (CPU model in each header), so it is rough.")
