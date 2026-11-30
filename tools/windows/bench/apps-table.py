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
known = ("v030", "native", "rewrite", "rewrite-fxsave", "linux-runsc", "linux-native")
extra = sorted(l for l in rows if l not in known)  # other labels of appspeed_runs, Windows columns before Linux's
order = [l for l in known[:4] if l in rows] + extra + [l for l in known[4:] if l in rows]
head = {"v030": "Windows v0.3.0 (default mode)", "native": "Windows native", "rewrite": "Windows rewrite",
        "rewrite-fxsave": "Windows rewrite-fxsave", "linux-runsc": "Linux runsc (systrap)", "linux-native": "Linux native"}
head.update({l: "Windows " + l for l in extra})
# (key, title, higher is better)
work = [("pgready_wall", "postgres: container start to pg_isready, host wall (s)", 0),
        ("pgsteady_wall", "postgres: the same, steady: last in the set, after the other apps (s)", 0),("pg_start", "postgres: initdb + start until pg_isready (s)", 0), ("pgbench_init", "postgres: pgbench -i -s 5 (s)", 0),
        ("pgbench_tps_ro", "postgres: pgbench -S -c 4 -T 20, read-only (tps)", 1),
        ("pgbench_tps", "postgres: pgbench -c 4 -T 20, TPC-B (tps)", 1),
        ("pgbench_tps_async", "postgres: TPC-B, synchronous_commit=off (tps)", 1),
        ("fsync_fdatasync", "postgres: pg_test_fsync fdatasync (ops/s)", 1), ("fsync_fsync", "postgres: pg_test_fsync fsync (ops/s)", 1),
        ("postgres_wall", "postgres: whole `run` on the host, start to exit (s)", 0), ("java_version", "java -version (s)", 0),
        ("javac", "javac of the test program (s)", 0), ("java_run", "java: 8 threads LongStream + 2M HashMap ops (s)", 0),
        ("node_start", "node -e 0 (s)", 0), ("node_loop", "node: 1e8-iteration loop (s)", 0),
        ("python_start", "python -c pass (s)", 0), ("python_work", "python: sqlite 200k rows + sha256 10 MB (s)", 0),
        ("redis_set", "redis-benchmark SET (req/s)", 1), ("redis_get", "redis-benchmark GET (req/s)", 1),
        ("javac_check", "javac of Check.java (s)", 0), ("java_threads", "java: Check threads, 8 threads (s)", 0),
        ("java_gc30", "java: Check gc 30 (30 s of GC pressure, wall s)", 0), ("jshell", "jshell -q, one println (s)", 0),
        ("cpu_loop", "CPU loop: python, 80M iterations (s)", 0)]


def med(l, k):
    v = rows[l].get(k)
    return statistics.median(v) if v and len(v) >= 3 and None not in v else None



def fmt(v, hib):
    return "fail" if v is None else ("%.0f" if hib else "%.2f") % v


def vs_native():
    """every column against Linux native: factor, with the column's CPU-loop ratio next to it"""
    ref = "linux-native"
    if ref not in rows:
        return
    cols = [l for l in order if l != ref]
    cpu0 = med(ref, "cpu_loop")
    print("### Against Linux native\n")
    print("| workload (median of 3) | " + " | ".join("%s (%s)" % (head[l], cpu_of(l)) for l in order) + " |")
    print("|---|" + "---|" * len(order))
    for k, title, hib in work:
        base = med(ref, k)
        cells = []
        for l in order:
            v = med(l, k)
            if v is None or not base or l == ref:
                cells.append(fmt(v, hib))
                continue
            c = med(l, "cpu_loop")
            f = " (%.1fx" % ((base / v) if hib else (v / base))
            f += ", cpu %.1fx)" % (c / cpu0) if c and cpu0 and k != "cpu_loop" else ")"
            cells.append(fmt(v, hib) + f)
        print("| %s | %s |" % (title, " | ".join(cells)))
    print("\nThe factor in brackets is how many times slower than Linux native (rates: native over the value); `cpu` is the CPU-loop time of the column over Linux native's, so the part of the factor that is just the CPU.")


def jshell_timeouts(l):
    v = rows[l].get("jshell_remote_timeout")
    return "%d of %d runs" % (sum(v), len(v)) if v and None not in v else "n/a"


def stage2():
    """Stage 2: the Windows modes against Linux runsc. Rate rows: % of runsc; time rows: factor (1.0x = same).
    cpu = CPU-loop time of the column over runsc's, norm = the value after dividing that out."""
    ref = "linux-runsc"
    if ref not in rows:
        return
    cols = [l for l in order if not l.startswith("linux")]
    cpu0 = med(ref, "cpu_loop")
    print("\n### Windows against Linux runsc (the Stage 2 reference)\n")
    print("| workload (median of 3) | Linux runsc | " + " | ".join(head[l] for l in cols) + " |")
    print("|---|---|" + "---|" * len(cols))
    for k, title, hib in work:
        b = med(ref, k)
        cells = [fmt(b, hib)]
        for l in cols:
            v, c = med(l, k), med(l, "cpu_loop")
            cr = (c / cpu0) if c and cpu0 else None
            if v is None or not b:
                cells.append("fail" if v is None else "n/a")
            elif k == "cpu_loop":
                cells.append("%.1f s = %.2fx" % (v, v / b))
            elif hib:
                cells.append("%.0f%%" % (100 * v / b) + (" (cpu %.2fx, norm %.0f%%)" % (cr, 100 * v / b * cr) if cr else ""))
            else:
                cells.append("%.1fx" % (v / b) + (" (cpu %.2fx, norm %.1fx)" % (cr, v / b / cr) if cr else ""))
        print("| %s | %s |" % (title, " | ".join(cells)))
    print("| jshell runs with 'Failed remote launch' | %s | %s |" % (jshell_timeouts(ref), " | ".join(jshell_timeouts(l) for l in cols)))
    print("\nRate rows are the column's value as % of Linux runsc (`norm` multiplies by the CPU ratio); time rows are the factor over runsc (`norm` divides by it). `cpu` is the CPU-loop time ratio: above 1 the Windows CPU is slower.")


def fsync_ratios(l, k):
    """Per fsync.sh run: the container's mean op time (1000 / ops/s of pg_test_fsync line k) over the mean of the
    Windows flush sets right before and after that run (set means, as pg_test_fsync's figure is a mean; results 3b)."""
    fl, c = rows[l].get("win_flush_ms") or [], rows[l].get(k) or []
    return [1000.0 / c[i] / ((fl[2 * i] + fl[2 * i + 1]) / 2) if c[i] and fl[2 * i] and fl[2 * i + 1] else None
            for i in range(min(len(fl) // 2, len(c)))]


def med_of(v):
    return statistics.median(v) if v and len(v) >= 3 and None not in v else None


def durable():
    """a plain Windows flush on the engine's disk against the container's durable writes (ms per op); the sync ratios
    are per fsync.sh run against the flush sets around it, median of 3"""
    print("\n### Durable writes: container against a plain Windows flush (same disk, interleaved)\n")
    print("| column | Windows flush 8 KiB, set mean (ms) | container fdatasync (ms) | container fsync (ms) | dd 8k oflag=dsync (ms/op) | fdatasync / flush | fsync / flush | dd / flush |")
    print("|---|---|---|---|---|---|---|---|")
    ms = lambda ops: 1000.0 / ops if ops else None
    f = lambda x: "%.3f" % x if x is not None else "n/a"
    r = lambda x: "%.2fx" % x if x is not None else "n/a"
    for l in order:
        fl, dd = med(l, "win_flush_ms"), med(l, "dd_dsync_200")
        vals = [fl, ms(med(l, "fsync_fdatasync")), ms(med(l, "fsync_fsync")), dd * 5 if dd else None]
        rd, rs = med_of(fsync_ratios(l, "fsync_fdatasync")), med_of(fsync_ratios(l, "fsync_fsync"))
        print("| %s | %s | %s | %s | %s | %s | %s | %s |" % (head[l], *[f(x) for x in vals], r(rd), r(rs), r(vals[3] / fl if vals[3] and fl else None)))


if __name__ == "__main__":
    vs_native()
    print("\nRunner CPUs: " + "; ".join("%s: %s" % (k, v) for k, v in sorted(cpus.items())))
    stage2()
    durable()
    print("\nWindows and Linux ran on different runners (CPU model in each header), so factors are rough.")
