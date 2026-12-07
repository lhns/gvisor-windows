# 3ze: Merge speed gate, calibration and first runs

Verdict: the merge gate of ADR 0052 is calibrated and works. Pairs of identical engines on one runner give the bounds: 20 for the ten rows of the 3za runs, 13 for the rest. The per-row bounds alone would not catch results 3za's regression (+1.7 s per `podman run`): its wall rows are either too noisy to gate or diluted. Two host-overhead rows, a run's wall time less the steps timed inside it, catch it at 1.65-2.40x against bounds of 1.25 and 1.35, and every same-code pair passes. The first demo run was VOID on a slow runner (CPU-loop ratio 1.89x), as the rule intends. Its rerun passes: 0 FAIL, worst gated row 1.085x.

Branch `merge-gate`. Node `ops-merge-speed-gate`. Tool `tools/windows/bench/stage2-check.py --gate merge`.

## Calibration

Same-code pairs: two columns of one engine, interleaved on one runner, median of 3 each. The pairs come from four runs:

| run | columns | pairs |
|---|---|---|
| 47316220106 | native1-3, native-ac1-3 (one commit) | 5 |
| 47337248294 | native1-3, native-ac1-3 (one commit) | 5 |
| 47388294381 | v060a-c (v0.6.0, 4fc00e2f4) and prea-c (9ac7666e57, just before 3za's regression), rewrite mode; the same speed | 7, 10 rows only |
| 47836437244 | base-MODE@f9723f2bc4 against MODE at the same commit, three modes | 3 |

Rule (owner, 2026-12-07): bound = max(1.10, 1 + 2 x the worst slowdown either way), rounded up to 0.05. A row whose bound would be above 1.5 is reported, not gated.

| row | worst either way | bound |
|---|---|---|
| pgbench_tps_ro | 1.027 | 1.10 |
| pgbench_tps_async | 1.086 | 1.20 |
| fsync_wall | 1.019 | 1.10 |
| pg_start | 1.113 | 1.25 |
| postgres_wall | 1.018 | 1.10 |
| pgsteady_in | 1.172 | 1.35 |
| pgsteady_wall | 1.178 | 1.40 |
| pgsteady_ovh | 1.163 | 1.35 |
| java_version | 1.222 | 1.45 |
| javac_check | 1.171 | 1.35 |
| javac | 1.136 | 1.30 |
| jshell | 1.180 | 1.40 |
| java_threads | 1.115 | 1.25 |
| java_gc30 | 1.005 | 1.10 |
| java_wall | 1.051 | 1.15 |
| node_loop | 1.117 | 1.25 |
| node_wall | 1.241 | 1.50 |
| python_ovh | 1.111 | 1.25 |
| redis_set | 1.071 | 1.15 |
| redis_get | 1.119 | 1.25 |
| cpu_loop | 1.136 | 1.30 |
| cpu_wall | 1.099 | 1.20 |

Reported only, with the worst value seen: fsync over flush 5.51, fdatasync over flush 3.77, pgready_in 1.60, java_run 1.64, dd_dsync_200 1.64, redis_wall 1.62, node_ovh 1.54, python_work 1.73, python_start 1.50, pgready_wall 1.43, pgbench_init 1.41, node_start 1.35, cpu_ovh 1.31, python_wall 1.30, pgbench_tps 1.30.

Much of that noise comes from one pair: rewrite-fxsave in 47836437244. Both of its columns ran the same commit, yet it shows python_work 1.73, redis_wall 1.62 and python_wall 1.30. Its geometric mean over all rows is 1.13, and 1.21 over the 10 rows of run 47388294381.

## Results 3za's regression

In run 47388294381 (rewrite mode), head (ffe1fac4b) against pre (9ac7666e57), the regression shows on these rows:

| row | slowdown, head against pre | under the bounds |
|---|---|---|
| python_wall | 1.66-1.88x | reported only |
| redis_wall | 1.75-1.53x | reported only |
| pgsteady_wall | 1.28-1.15x | passes, bound 1.40 |
| cpu_wall | 1.13-1.11x | passes, bound 1.20 |

No ratio aggregate over these rows separates it from noise:
- **3za:** the geometric mean over the 10 rows is 1.13-1.18.
- **Same-code pair:** the rewrite-fxsave pair above reaches 1.21.

The regression is a fixed cost per `podman run`. Two things hide it from the ratio rows:
- **Long rows:** the fixed cost is small next to their own length, so their ratio barely moves.
- **Short wall rows:** their run-to-run noise is larger than the cost.

**Overhead rows** (kind `ovh`) take out the time measured inside the container. Per run, the row is the host wall time less the steps timed inside, then the median of 3:

| row | wall | less |
|---|---|---|
| python_ovh | python_wall | python_start, python_work |
| pgsteady_ovh | pgsteady_wall | pgsteady_in |
| node_ovh | node_wall | node_start, node_loop |
| cpu_ovh | cpu_wall | cpu_loop |

These rows need no new measurement: they derive from values the job already records.

Pre's overhead is 1.3-2.1 s and head's 2.7-3.7 s. `stage2-check.py --gate merge` on run 47388294381, with pre relabelled `base-native` and head `native`, gives these slowdowns. Missing rows are ignored: this run has only 10 keys and no Linux column.

| pair | python_ovh (bound 1.25) | pgsteady_ovh (bound 1.35) | cpu_ovh (reported) | result |
|---|---|---|---|---|
| prea:heada | 2.07x | 1.81x | 2.16x | FAIL |
| preb:headb | 2.32x | 1.65x | 2.19x | FAIL |
| prea:headb | 2.40x | 1.71x | 2.08x | FAIL |
| preb:heada | 2.00x | 1.74x | 2.27x | FAIL |

Mapped the same way, all 17 same-code pairs of runs 47316220106, 47337248294 and 47388294381 have no row failing on its value. Run 47836437244 with its own labels and its Linux column passes: 0 FAIL, runner 1.34x.

## VOID limit

A run is VOID when the CPU loop of its native column is more than 1.5x slower than Linux runsc:
- **Passing runs** of the raw release limits reached up to 1.41x (47740099161).
- **Good code failed only on CPU-bound rows** from 1.73x up (47569271385, 47722858174: 1.73-2.28x, 6 FAIL).
- **Below the limit the raw table can still fail good code:** 47836437244 (1.34x, same code in both columns) failed steady postgres start at 3.40-3.97x in all three modes. VOID only removes the runners where the raw limits are certainly unfair; merges are judged by the merge gate, not by the raw table.

## Demo: this branch against v0.7.0 (a85a9d5d9), jobs=appspeed, gate=merge

The default columns were `base-MODE@a85a9d5d9` and `MODE` in each of the three modes, interleaved.

**Run 47859932395 (c51fa47230): VOID.**
- **Runner:** base-native's CPU loop was 1.89x Linux runsc's, and the candidate's native column 1.80x.
- **Merge gate:** 0 FAIL. The worst gated row was redis_set in rewrite mode, 1.14x against a bound of 1.15.
- **Raw release table** (information only): 6 FAIL.
  - pgbench -S: 39%, 32% and 32% of runsc.
  - TPC-B with synchronous_commit=off: 42% in native.
  - Steady postgres start: 3.20x and 3.15x in the rewrite modes.

This is the case the VOID rule is for: on a slow runner the raw limits fail on good code. The job failed with a VOID error.

**Run 47878818749 (c51fa47230): PASS.**
- **Runner:** 1.02x.
- **Merge gate:** 0 FAIL over 66 gated rows, slowdowns 0.936-1.085x. The highest was pgsteady_in in rewrite mode, 1.085x.
- **Overhead rows:** pgsteady_ovh 0.995-1.048x, python_ovh 1.000-1.042x.
- **Release table:** also 0 FAIL.

## Node lazy text faults (run 47836437244)

This run had extra Node-only legs: `nodelazy-MODE` (lazy text) and `nodeeager-MODE` (`WINSTUB_LAZYTEXT=0`), with `GVISOR_PROFSTATS=1`.
- **Profile counters:** Node's lazy legs record no lazy-fault PROFSTATS key at all, so Node takes no lazy text faults.
- **Node timings, lazy against eager:** node_loop medians are native 1.04 s against 1.04 s and rewrite 1.68 s against 1.58 s (1.06x, within node_loop's bound of 1.25). node_wall is 1.05x in native, and lazy is faster (0.77x) in rewrite.

A prefetch of the certain edges for lazy text is therefore not justified by Node.
