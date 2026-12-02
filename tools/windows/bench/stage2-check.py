#!/usr/bin/env python3
"""Stage 2 check: every Windows mode of the appspeed run against the owner's thresholds, judged on the raw value against
Linux runsc of the same run (median of 3), with the CPU-loop ratio printed beside it. Exits 1 on any FAIL; a missing or
failed value is a FAIL.

Usage: stage2-check.py DIR   (the downloaded results-speed-* artifacts, as for apps-table.py)"""
import importlib.util
import os
import sys

sys.dont_write_bytecode = True  # importing apps-table.py would leave a __pycache__ in the tree

# The thresholds, fixed by the owner on 2026-11-30 (docs/results/2y-stage2-first.md, last section). Every row is judged
# on the raw factor; the CPU-corrected figure is printed beside it, not applied. Postgres time-to-ready too: owner
# decision of 2026-12-01 via Fable (docs/results/3d-stage2-verdict.md), which supersedes the CPU-corrected rule of the
# same day. The steady start is gated; the first start after the pull is printed but not gated (owner, 2026-12-02): its
# extra time is Windows still writing the pulled image to disk (results 3b), bimodal at about 5-6 s or 9-12 s with or
# without the engine's changes.
MODES = ("native", "rewrite", "rewrite-fxsave")
THRESHOLDS = [
    # (key, measure, kind, limit per mode): kind "pct" is a rate as % of
    # runsc (at least), "x" a time as a factor over runsc (at most), "flush" a container sync over the Windows flush
    # sets around it (at most). A limit of None prints the row without judging it.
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
    ("pgready_wall", "postgres time-to-ready, first starts after the pull, x runsc (reported, not gated)", "x", None),
    ("pgsteady_wall", "postgres time-to-ready, steady (after the other apps), x runsc", "x", 3.0),
]

spec = importlib.util.spec_from_file_location("apps_table", os.path.join(os.path.dirname(os.path.abspath(__file__)), "apps-table.py"))
t = importlib.util.module_from_spec(spec)
spec.loader.exec_module(t)  # loads sys.argv[1]


def check():
    ref = "linux-runsc"
    cpu0 = t.med(ref, "cpu_loop") if ref in t.rows else None
    fails = 0
    print("### Stage 2 thresholds (results 2y), raw against Linux runsc, median of 3\n")
    print("| measure | mode | raw value | threshold | CPU-loop ratio | CPU-corrected | Windows / Linux runsc | result |")
    print("|---|---|---|---|---|---|---|---|")
    for key, title, kind, lim in THRESHOLDS:
        for mo in MODES:
            limit = lim[mo] if isinstance(lim, dict) else lim
            gated = limit is not None
            have = mo in t.rows
            c = t.med(mo, "cpu_loop") if have else None
            cr = c / cpu0 if c and cpu0 else None
            v = norm = None; abs_ = "n/a"
            if not have:
                pass
            elif kind == "flush":
                v = t.med_of(t.fsync_ratios(mo, key))
            else:
                w, b = t.med(mo, key), t.med(ref, key) if ref in t.rows else None
                if kind == "x" and w and b:
                    abs_ = "%.2f s / %.2f s" % (w, b)
                if w and b:
                    v = 100 * w / b if kind == "pct" else w / b
                    norm = (v * cr if kind == "pct" else v / cr) if cr else None
            if kind == "pct":
                ok, val, thr, nv = v is not None and v >= limit, "%.0f%%" % v if v is not None else "missing", ">= %d%%" % limit, "%.0f%%" % norm if norm else "n/a"
            else:
                ok, val, thr, nv = v is not None and (not gated or v <= limit), "%.2fx" % v if v is not None else "missing", "<= %gx" % limit if gated else "reported", "%.2fx" % norm if norm else "n/a"
            fails += not ok
            res = ("PASS" if ok else "FAIL") if gated else ("info" if ok else "FAIL")
            print("| %s | %s | %s | %s | %s | %s | %s | %s |" % (title, mo, val, thr, "%.2fx" % cr if cr else "n/a", nv, abs_, res))
    print("\nCPU-loop ratio: the mode's CPU-loop time over Linux runsc's (above 1 the Windows CPU is slower). The flush rows "
          "are ratios on the Windows side only, so their corrected figure is n/a. Every row is judged on the raw value. %d FAIL." % fails)
    return fails


if __name__ == "__main__":
    sys.exit(1 if check() else 0)
