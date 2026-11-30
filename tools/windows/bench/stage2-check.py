#!/usr/bin/env python3
"""Stage 2 check: every Windows mode of the appspeed run against the owner's thresholds, judged on the raw value against
Linux runsc of the same run (median of 3), with the CPU-loop ratio printed beside it. Exits 1 on any FAIL; a missing or
failed value is a FAIL.

Usage: stage2-check.py DIR   (the downloaded results-speed-* artifacts, as for apps-table.py)"""
import importlib.util
import os
import sys

sys.dont_write_bytecode = True  # importing apps-table.py would leave a __pycache__ in the tree

# The thresholds, fixed by the owner on 2026-11-30 (docs/results/2y-stage2-first.md, last section). Judged on the raw
# factor, except postgres time-to-ready: owner decision of 2026-12-01 (docs/results/3d-stage2-verdict.md), both rows
# gated on the CPU-corrected factor (raw divided by the CPU-loop ratio), raw printed beside it.
MODES = ("native", "rewrite", "rewrite-fxsave")
THRESHOLDS = [
    # (key, measure, kind, limit per mode[, "norm": gate on the CPU-corrected figure]): kind "pct" is a rate as % of
    # runsc (at least), "x" a time as a factor over runsc (at most), "flush" a container sync over the Windows flush
    # sets around it (at most).
    ("pgbench_tps_ro", "pgbench -S, % of runsc", "pct", {"native": 50, "rewrite": 33, "rewrite-fxsave": 33}),
    ("pgbench_tps_async", "TPC-B synchronous_commit=off, % of runsc", "pct", {"native": 50, "rewrite": 33, "rewrite-fxsave": 33}),
    ("fsync_fsync", "one container fsync / Windows flush", "flush", 2.0),
    ("fsync_fdatasync", "one container fdatasync / Windows flush", "flush", 2.0),
    ("java_version", "java -version, x runsc", "x", 10.0),
    ("javac_check", "javac of Check.java, x runsc", "x", 10.0),
    ("javac", "javac of the test program, x runsc", "x", 10.0),
    ("jshell", "jshell -q, x runsc", "x", 10.0),
    ("java_threads", "Check threads (8 threads), x runsc", "x", 10.0),
    ("java_run", "test program (8 threads LongStream + HashMap), x runsc", "x", 10.0),
    ("pgready_wall", "postgres time-to-ready, first starts after the pull, x runsc (CPU-corrected)", "x", 3.0, "norm"),
    ("pgsteady_wall", "postgres time-to-ready, steady (after the other apps), x runsc (CPU-corrected)", "x", 3.0, "norm"),
]

spec = importlib.util.spec_from_file_location("apps_table", os.path.join(os.path.dirname(os.path.abspath(__file__)), "apps-table.py"))
t = importlib.util.module_from_spec(spec)
spec.loader.exec_module(t)  # loads sys.argv[1]


def check():
    ref = "linux-runsc"
    cpu0 = t.med(ref, "cpu_loop") if ref in t.rows else None
    fails = 0
    print("### Stage 2 thresholds (results 2y), raw against Linux runsc, median of 3\n")
    print("| measure | mode | raw value | threshold | CPU-loop ratio | CPU-corrected | result |")
    print("|---|---|---|---|---|---|---|")
    for key, title, kind, lim, *gate in THRESHOLDS:
        for mo in MODES:
            limit = lim[mo] if isinstance(lim, dict) else lim
            have = mo in t.rows
            c = t.med(mo, "cpu_loop") if have else None
            cr = c / cpu0 if c and cpu0 else None
            v = norm = None
            if not have:
                pass
            elif kind == "flush":
                v = t.med_of(t.fsync_ratios(mo, key))
            else:
                w, b = t.med(mo, key), t.med(ref, key) if ref in t.rows else None
                if w and b:
                    v = 100 * w / b if kind == "pct" else w / b
                    norm = (v * cr if kind == "pct" else v / cr) if cr else None
            g = norm if gate == ["norm"] else v  # the figure the gate judges
            if kind == "pct":
                ok, val, thr, nv = g is not None and g >= limit, "%.0f%%" % v if v is not None else "missing", ">= %d%%" % limit, "%.0f%%" % norm if norm else "n/a"
            else:
                ok, val, thr, nv = g is not None and g <= limit, "%.2fx" % v if v is not None else "missing", "<= %gx" % limit, "%.2fx" % norm if norm else "n/a"
            fails += not ok
            print("| %s | %s | %s | %s | %s | %s | %s |" % (title, mo, val, thr, "%.2fx" % cr if cr else "n/a", nv, "PASS" if ok else "FAIL"))
    print("\nCPU-loop ratio: the mode's CPU-loop time over Linux runsc's (above 1 the Windows CPU is slower). The flush rows "
          "are ratios on the Windows side only, so their corrected figure is n/a. Rows marked (CPU-corrected) are judged on the "
          "corrected figure (owner, 2026-12-01), every other row on the raw value. %d FAIL." % fails)
    return fails


if __name__ == "__main__":
    sys.exit(1 if check() else 0)
