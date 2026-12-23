#!/usr/bin/env python3
"""Speed check of an appspeed run (ADR 0052), two gates:

- release: every Windows mode against the owner's limits, judged on the raw value against Linux runsc of the same run
  (median of 3), with the CPU-loop ratio printed beside it.
- merge: each mode's candidate column (label <mode>) against the last release's engine (label base-<mode>, built from
  tools/windows/bench/baseline-ref) on the same runner, interleaved; a row passes while candidate over baseline stays
  within its bound (MERGE_ROWS, calibrated in results 3ze). The release table is printed too, for information.

Both gates first check the runner and call a run on a runner outside the check's range VOID, neither pass nor fail, to
be rerun. The release gate judges raw values against Linux runsc, so its check is the Windows/Linux CPU-loop ratio
(VOID above VOID_CPU). The merge gate compares two engines on the same Windows runner, so its check is that runner alone:
the baseline's native CPU loop against the reference of its CPU model (VOID above WIN_CPU_OUTLIER times it; a model
without a reference falls back to the ratio). A missing or failed value is a FAIL.

Usage: stage2-check.py DIR [--gate merge|release]   (DIR: the downloaded results-speed-* artifacts, as for apps-table.py)
Exit: 0 pass, 1 FAIL, 2 VOID."""
import glob
import importlib.util
import os
import re
import sys

sys.dont_write_bytecode = True  # importing apps-table.py would leave a __pycache__ in the tree

# The thresholds, fixed by the owner on 2026-11-30 (docs/results/2y-stage2-first.md, last section). Every row is judged
# on the raw factor; the CPU-corrected figure is printed beside it, not applied. Postgres time-to-ready too: owner
# decision of 2026-12-01 via Fable (docs/results/3d-stage2-verdict.md), which supersedes the CPU-corrected rule of the
# same day. The steady start is gated; the first start after the pull is printed but not gated (owner, 2026-12-02): its
# extra time is Windows still writing the pulled image to disk (results 3b), bimodal at about 5-6 s or 9-12 s with or
# without the engine's changes.
MODES = ("native", "rewrite", "rewrite-fxsave")
# The merge gate compares native and rewrite only: since ADR 0056 rewrite-fxsave runs the xsave path on XSAVE hosts (all
# runners), and the baseline engine's forced fxsave loses upper vector state (it hung in run 48182327069).
MERGE_MODES = ("native", "rewrite")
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

# Merge gate (ADR 0052): (key, measure, kind, bound). kind "x" is a time (slowdown = candidate / baseline), "pct" a rate
# (slowdown = baseline / candidate), "flush" a container sync over the Windows flush sets around it (candidate ratio /
# baseline ratio), "ovh" a podman run's host overhead in seconds (OVH: the host wall time less the timed steps inside,
# per run). A row fails when its slowdown, median of 3 on both sides, is above the bound. Bounds (results 3ze): max(1.10,
# 1 + 2 x the worst slowdown either way between identical engines in two columns, 13-20 pairs from runs 47316220106,
# 47337248294, 47388294381, 47836437244), rounded up to 0.05; a row whose bound would be above 1.5 is too noisy to gate
# and is reported (bound None). The ovh rows catch a fixed cost per podman run, which the long rows dilute (results 3za:
# +1.7 s a run gave python_ovh 2.0-2.4x and pgsteady_ovh 1.65-1.81x, python_wall 1.6-1.9x but too noisy to gate).
MERGE_ROWS = [
    ("pgbench_tps_ro", "pgbench -S (tps)", "pct", 1.10),
    ("pgbench_tps", "pgbench TPC-B (tps)", "pct", None),
    ("pgbench_tps_async", "TPC-B synchronous_commit=off (tps)", "pct", 1.20),
    ("fsync_fsync", "one container fsync / Windows flush", "flush", None),
    ("fsync_fdatasync", "one container fdatasync / Windows flush", "flush", None),
    ("dd_dsync_200", "dd of 200 dsync blocks (s)", "x", None),
    ("fsync_wall", "whole podman run of fsync.sh, host wall (s)", "x", 1.10),
    ("pg_start", "postgres initdb + start (s)", "x", 1.25),
    ("pgbench_init", "pgbench -i -s 5 (s)", "x", None),
    ("postgres_wall", "whole podman run of postgres.sh, host wall (s)", "x", 1.10),
    ("pgready_in", "postgres time-to-ready inside, first start after the pull (s)", "x", None),
    ("pgready_wall", "postgres time-to-ready, first start after the pull (s)", "x", None),
    ("pgsteady_in", "postgres time-to-ready inside, steady (s)", "x", 1.35),
    ("pgsteady_wall", "postgres time-to-ready, steady (s)", "x", 1.40),
    ("pgsteady_ovh", "pgsteady run, host overhead: wall less time-to-ready inside (s)", "ovh", 1.35),
    ("java_version", "java -version (s)", "x", 1.45),
    ("javac_check", "javac of Check.java (s)", "x", 1.35),
    ("javac", "javac of the test program (s)", "x", 1.30),
    ("jshell", "jshell -q (s)", "x", 1.40),
    ("java_threads", "Check threads, 8 threads (s)", "x", 1.25),
    ("java_gc30", "Check gc, 30 s (s)", "x", 1.10),
    ("java_run", "test program, 8 threads LongStream + HashMap (s)", "x", None),
    ("java_wall", "whole podman run of java.sh, host wall (s)", "x", 1.15),
    ("node_start", "node -e 0 (s)", "x", None),
    ("node_loop", "node 1e8 loop (s)", "x", 1.25),
    ("node_wall", "whole podman run of node.sh, host wall (s)", "x", 1.50),
    ("node_ovh", "node run, host overhead: wall less start and loop (s)", "ovh", None),
    ("python_start", "python -c pass (s)", "x", None),
    ("python_work", "python sqlite + sha256 (s)", "x", None),
    ("python_wall", "whole podman run of python.sh, host wall (s)", "x", None),
    ("python_ovh", "python run, host overhead: wall less start and work (s)", "ovh", 1.25),
    ("redis_set", "redis-benchmark SET (req/s)", "pct", 1.15),
    ("redis_get", "redis-benchmark GET (req/s)", "pct", 1.25),
    ("redis_wall", "whole podman run of redis.sh, host wall (s)", "x", None),
    ("cpu_loop", "CPU loop (s)", "x", 1.30),
    ("cpu_wall", "whole podman run of cpu.sh, host wall (s)", "x", 1.20),
    ("cpu_ovh", "cpu run, host overhead: wall less the loop (s)", "ovh", None),
]
# Known slowdowns (owner decisions): (key, mode) -> (node, ceiling). Within its bound the row passes as usual; above it,
# up to the ceiling, it is shown as known against the open node and does not fail the gate; above the ceiling it fails.
KNOWN = {
    # Native Java threads: a noisy row on CI runners (+-15 % within one runner), judged by an interleaved A/B with 3 or
    # more reps, not by one gate run (the parity merge's step was noise: 49952630968, 49952847948, 49942974894). Up to
    # 1.40 it shows as known; above it the gate fails, and a real regression below it needs the A/B.
    ("java_threads", "native"): ("ops-merge-speed-gate", 1.40),
    # Python's host overhead: identical engines differ by up to 1.16x on one runner, with rare multi-second outliers
    # (50240890299, 50241080924: v0.8.0 against v0.8.0, interleaved); two gate runs failed at 1.33
    # and 1.26 while interleaved A/Bs put the same code at 0.81-1.27x. Judged by an interleaved A/B with 3 or more reps.
    ("python_ovh", "native"): ("ops-merge-speed-gate", 1.40),
    ("python_ovh", "rewrite"): ("ops-merge-speed-gate", 1.40),
}
OVH = {"pgsteady_ovh": ("pgsteady_wall", ("pgsteady_in",)), "node_ovh": ("node_wall", ("node_start", "node_loop")),
       "python_ovh": ("python_wall", ("python_start", "python_work")), "cpu_ovh": ("cpu_wall", ("cpu_loop",))}
# VOID: the native column's CPU-loop time over Linux runsc's (the baseline's in a merge run, the candidate's in a release
# run; native, as the rewrite modes add their own cost to the loop). Above this the runner is too slow for the raw
# release limits: results 3ze, from every appspeed run with a check (passing runs up to 1.41x, CPU-only failures from 1.73x).
VOID_CPU = 1.5

# The merge gate's runner check (owner, 2026-12-23; note in ADR 0052): the Linux and Windows jobs land on runner pools
# with different CPUs, and the ratio above made a merge run VOID whenever an old Windows CPU met a new Linux one (six
# VOIDs, 1.53 to 1.84x, every one with 0 FAIL: 50835090285, 50850786201, 50889520356, 51067369216, 51151718755,
# 51164619413), although the merge comparison never involves Linux. So the Windows runner is judged by its own CPU loop
# (base-native, seconds, median of 3) against the median of past merge runs on the same CPU model; it is VOID only as an
# outlier for its model. References: median of the merge and release runs of windows-profile up to 2026-12-22
# (tools/windows/bench/gate-calibration/winrunner.py rebuilds them from the appspeed-table logs; spread within a model
# up to 1.12x of its median). Keys are the CPU model in upper case, spaces collapsed.
WIN_CPU_REF = {
    "AMD EPYC 7763 64-CORE PROCESSOR": 12.0,
    "AMD EPYC 9V45 96-CORE PROCESSOR": 6.8,
    "AMD EPYC 9V74 80-CORE PROCESSOR": 9.7,
    "INTEL(R) XEON(R) PLATINUM 8573C": 9.85,
    "INTEL(R) XEON(R) 6973P-C": 7.6,
    "INTEL(R) XEON(R) PLATINUM 8370C CPU @ 2.80GHZ": 12.4,
}
WIN_CPU_OUTLIER = 1.25

args = sys.argv[1:]
gate = "release"
if "--gate" in args:
    i = args.index("--gate"); gate = args[i + 1]; del args[i:i + 2]
if gate not in ("merge", "release") or len(args) != 1:
    sys.exit(__doc__)
sys.argv[1:] = args
spec = importlib.util.spec_from_file_location("apps_table", os.path.join(os.path.dirname(os.path.abspath(__file__)), "apps-table.py"))
t = importlib.util.module_from_spec(spec)
spec.loader.exec_module(t)  # loads sys.argv[1]


def release(gating):
    ref = "linux-runsc"
    cpu0 = t.med(ref, "cpu_loop") if ref in t.rows else None
    fails = 0
    print("### Release limits (results 2y), raw against Linux runsc, median of 3%s\n" % ("" if gating else ": for information, not gated in a merge run"))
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
            if not gating:
                res = "info, " + res
            print("| %s | %s | %s | %s | %s | %s | %s | %s |" % (title, mo, val, thr, "%.2fx" % cr if cr else "n/a", nv, abs_, res))
    print("\nCPU-loop ratio: the mode's CPU-loop time over Linux runsc's (above 1 the Windows CPU is slower). The flush rows "
          "are ratios on the Windows side only, so their corrected figure is n/a. Every row is judged on the raw value. %d FAIL%s." % (fails, "" if gating else " (not gated)"))
    return fails


def ovh(col, key):
    """median over the runs of wall less the timed steps inside, None where a value is missing"""
    wall, parts = OVH[key]
    vals = [t.rows[col].get(k) for k in (wall,) + parts]
    if any(not v or len(v) < 3 or None in v for v in vals):
        return None
    return t.med_of([vals[0][i] - sum(v[i] for v in vals[1:]) for i in range(3)])


def slowdown(base, cand, key, kind):
    """(baseline value, candidate value, slowdown) for one row, None where a value is missing"""
    if kind == "flush":
        b, c = t.med_of(t.fsync_ratios(base, key)), t.med_of(t.fsync_ratios(cand, key))
    elif kind == "ovh":
        b, c = ovh(base, key), ovh(cand, key)
    else:
        b, c = t.med(base, key), t.med(cand, key)
    if not b or not c:
        return b, c, None
    return b, c, (b / c if kind == "pct" else c / b)


def merge():
    fails = 0
    print("### Merge gate (ADR 0052): candidate against the last release's engine, same runner, median of 3\n")
    print("| measure | mode | baseline | candidate | slowdown | bound | result |")
    print("|---|---|---|---|---|---|---|")
    for key, title, kind, bound in MERGE_ROWS:
        for mo in MERGE_MODES:
            base, cand = "base-" + mo, mo
            b = c = r = None
            if base in t.rows and cand in t.rows:
                b, c, r = slowdown(base, cand, key, kind)
            ok = r is not None and (bound is None or r <= bound)
            res = "FAIL" if not ok else ("PASS" if bound is not None else "info")
            if not ok and r is not None and (key, mo) in KNOWN and r <= KNOWN[key, mo][1]:
                ok, res = True, "known (%s, up to %.2fx)" % KNOWN[key, mo]
            fails += not ok
            f = (lambda v: "%.0f" % v) if kind == "pct" else (lambda v: "%.2f" % v)
            print("| %s | %s | %s | %s | %s | %s | %s |" % (title, mo, f(b) if b else "missing", f(c) if c else "missing",
                  "%.3fx" % r if r else "n/a", "<= %.2fx" % bound if bound else "reported", res))
    print("\nSlowdown: candidate over baseline for times, baseline over candidate for rates (above 1 the candidate is slower). "
          "A row without a bound was too noisy between identical engines to gate (results 3ze); it is printed, and a "
          "missing value still fails. %d FAIL." % fails)
    return fails


def refs():
    """the commit of each Windows column, from the refs-windows.txt of the appspeed job"""
    out = []
    for f in sorted(glob.glob(os.path.join(sys.argv[1], "**", "refs-*.txt"), recursive=True)):
        out += [l.strip() for l in open(f, encoding="utf-8", errors="replace") if l.strip()]
    return out


def cpu_model(s):
    """the CPU model of a cpu-*.txt, normalized as the keys of WIN_CPU_REF"""
    s = re.sub(r"\(\d+ logical CPUs\)", "", s or "")
    return re.sub(r"\s+", " ", s).strip().upper()


def void():
    """the runner check: VOID?"""
    if gate == "merge":
        model = cpu_model(t.cpus.get("windows"))
        c = t.med("base-native", "cpu_loop") if "base-native" in t.rows else None
        ref = WIN_CPU_REF.get(model)
        if ref and c:
            r = c / ref
            print("Runner check: CPU loop of base-native on %s: %.2f s, %.2fx its model's reference %.2f s (VOID above %.2fx)."
                  % (model, c, r, ref, WIN_CPU_OUTLIER))
            return r > WIN_CPU_OUTLIER
        print("Runner check: no reference CPU loop for %s; the Windows/Linux ratio applies." % (model or "an unknown CPU"))
    col = "base-native" if gate == "merge" else "native"
    ref = "linux-runsc"
    c = t.med(col, "cpu_loop") if col in t.rows else None
    c0 = t.med(ref, "cpu_loop") if ref in t.rows else None
    r = c / c0 if c and c0 else None
    print("Runner check: CPU loop of %s over %s: %s (VOID above %.2fx)." % (col, ref, "%.2fx" % r if r else "n/a", VOID_CPU))
    return r is None or r > VOID_CPU


if __name__ == "__main__":
    print("## Speed check, %s gate\n" % gate)
    for l in refs():
        print("- " + l)
    print()
    is_void = void()
    if is_void:
        print("\n**VOID**: the runner is outside the check's range (or the CPU loop is missing). Neither pass nor fail: rerun.\n")
    fails = merge() if gate == "merge" else 0
    print()
    rel = release(gate == "release")
    fails += rel if gate == "release" else 0
    verdict = "VOID" if is_void else ("FAIL" if fails else "PASS")
    print("\n**%s** (%s gate, %d FAIL)" % (verdict, gate, fails))
    sys.exit(2 if is_void else (1 if fails else 0))
