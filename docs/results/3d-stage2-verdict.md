# 3d: Stage 2 verdict in CI

Verdict: in CI every Stage 2 threshold is met in all three modes except postgres time-to-ready right after an image pull in the rewrite modes (4.66x and 4.45x Linux runsc CPU-corrected, limit 3x), which comes from the pull's pending disk write-back, not from the Sentry; the steady start meets it (2.47x to 2.85x corrected).

Nodes: `ops-stage2-check`, `ops-stage2-pg-gate-corrected`, `ops-stage2-pg-gate-raw`, `ops-stage2-verdict`, `platform-pg-first-run-after-pull`, `platform-engine-hang-after-idle`. Branches `stage2-finish` and `stage2-raw` (the raw gate).

## Revised verdict: every row raw (2026-12-01)

Revised verdict: judged raw, as every other row, postgres time-to-ready passes too, so on run 46518102819 every Stage 2 threshold is met in all three modes (0 FAIL); the postgres rows pass only on this runner pair and would fail on the pair of results 3c.

- **The rule.** The owner, through Fable, put postgres time-to-ready back on the raw factor (at most 3x), like every other row. This supersedes the CPU-corrected rule of the same day (below).
  - The goal asks for the CPU-loop ratio printed beside each factor, not applied to it.
  - This row is bound by the disk (initdb's flushes, with the CPU at 4 to 7 %), so dividing it by a CPU ratio biases it in either direction.
  - The CPU loop runs inside the sandbox of each mode, so the correction would also forgive the engine's own CPU overhead.
  - Taking the better of the two figures was rejected: that picks the statistic after seeing the data.
  - Both postgres rows stay gated, the first starts after a pull included.
- **The check.** `stage2-check.py` judges every row raw. It still prints the corrected figure and, for time rows, the Windows and Linux seconds. Re-run on 46518102819's data, nothing measured again, it gives 0 FAIL:

  | postgres time-to-ready (raw, limit 3x) | native | rewrite | rewrite-fxsave |
  |---|---|---|---|
  | first starts after the pull (runsc 3.12 s) | 1.41x, 4.41 s | 2.87x, 8.95 s | 2.69x, 8.38 s |
  | steady (runsc 3.07 s) | 1.40x, 4.29 s | 1.75x, 5.38 s | 1.59x, 4.88 s |

- **This row flips with the Linux runner it draws.** On the pair of results 3c (run 46493300241), Linux runsc started postgres in 1.70 s. There, even the third start of each mode (7.35, 7.04 and 6.89 s) was 4.1x to 4.3x raw, and the median of the first starts was 4.6x to 5.8x. The rewrite modes' 2.87x and 2.69x here also sit close to the limit. So this pass is one draw of the runners, not a margin.
- The sections below keep the CPU-corrected verdict as it was first written. In them, read "fail" for the postgres rows as superseded by this section.

## Runs

- [46518102819](https://github.com/lhns/gvisor-windows/actions/runs/46518102819), `windows-profile` with `jobs=pgstart,appspeed`, `appspeed_runs=native,rewrite,rewrite-fxsave`, `pg_modes=rewrite-fxsave:ProfFirst=1,rewrite-fxsave:Idle=120,rewrite-fxsave,native:Idle=120,rewrite:Idle=120`, on `5ff1ebeca`.
- appspeed: Windows runner AMD EPYC 9V45, Linux runner AMD EPYC 7763, 4 CPUs each. The CPU loop took 6.7 s (native), 7.2 s (rewrite) and 7.1 s (rewrite-fxsave) on Windows and 11.8 s on Linux runsc. The CPU-loop ratio is 0.57x to 0.62x, so the Windows CPU was the faster one this time.
- pgstart: Windows runner AMD EPYC 7763, CPU-loop ratio 1.26x to 1.57x.
- The check in that run's `appspeed-table` job gated every row raw and printed 0 FAIL. The owner then set the postgres rule below (`dc50d347d`). The verdict here is `stage2-check.py` of the branch head, run on that run's downloaded data. Nothing was measured again: only the check changed after `5ff1ebeca`.

## What changed

- **Flush method** (`5ff1ebeca`). appspeed now measures the Windows flush as pgstart does (results 3b).
  - `fsync.sh` (pg_test_fsync, fdatasync and fsync lines) is its own entry of the app set.
  - Each of its three runs sits between two flush sets of `winflush.ps1`, the function pgstart uses too. A set is 20 warm-up ops, then 200 writes of 8 KiB at offset 0 of a preallocated 16 MiB file, each followed by `FlushFileBuffers`.
  - The ratio of a run is the container's mean op time over the mean of the two sets around it; the table takes the median of the three. `postgres.sh` no longer runs pg_test_fsync.
- **Steady postgres start.** `pgsteady.sh` (as `pgready.sh`) runs last in the app set, minutes after the pulls. It is a second time-to-ready row next to the first starts after the pull.
- **Stage 2 check** (`tools/windows/bench/stage2-check.py`, a new step of the dispatch-only `appspeed-table` job).
  - It compares every mode with the thresholds in the block at its top and prints PASS or FAIL per row, with the CPU-loop ratio and the CPU-corrected figure beside it.
  - It fails the job on any FAIL. A missing or failed value counts as FAIL.
- **pgstart options.** A `pg_modes` entry takes `mode:K=V+K=V`: `Idle=N` waits N s after the pull, and `ProfFirst=1` profiles the first engine.

## Owner decisions on postgres time-to-ready (2026-12-01)

- Both rows stay gated: the first starts after a pull and the steady start.
- For postgres time-to-ready only, the gate is the CPU-corrected factor: the raw factor divided by the CPU-loop ratio, at most 3x. Both figures are printed.
- Every other row is judged raw.
- The rows added beyond the owner's list are kept: fdatasync next to fsync, the small-program javac, and the threads test program (B).

## Stage 2 thresholds against the measured values

Median of 3 against Linux runsc (systrap) of the same run. CPU-loop ratio: native 0.57x, rewrite 0.62x, rewrite-fxsave 0.60x. A cell reads raw, then CPU-corrected in brackets; the figure that is gated is in bold.

| measure | threshold | native | rewrite | rewrite-fxsave | result |
|---|---|---|---|---|---|
| pgbench -S, % of runsc (8461 tps) | native >= 50 %, rewrite >= 33 % | **374 %** (212 %) | **336 %** (207 %) | **365 %** (220 %) | pass |
| TPC-B synchronous_commit=off, % of runsc (1449 tps) | the same | **276 %** (156 %) | **244 %** (150 %) | **254 %** (153 %) | pass |
| one container fsync / Windows flush | <= 2x | **1.50x** | **1.01x** | **1.03x** | pass |
| one container fdatasync / Windows flush | <= 2x | **1.49x** | **1.02x** | **1.05x** | pass |
| java -version (runsc 0.10 s) | <= 10x | **2.10x** (3.71x) | **2.50x** (4.06x) | **2.60x** (4.31x) | pass |
| javac of Check.java (1.02 s) | <= 10x | **1.75x** (3.10x) | **1.09x** (1.77x) | **1.03x** (1.71x) | pass |
| javac of the test program (0.91 s) | <= 10x | **1.34x** (2.37x) | **1.08x** (1.75x) | **1.01x** (1.68x) | pass |
| jshell -q (1.88 s) | <= 10x | **1.63x** (2.88x) | **1.14x** (1.85x) | **1.07x** (1.77x) | pass |
| Check threads, 8 threads (0.40 s) | <= 10x | **1.30x** (2.29x) | **1.40x** (2.28x) | **1.35x** (2.24x) | pass |
| test program B, 8 threads (0.36 s) | <= 10x | **1.64x** (2.89x) | **2.42x** (3.93x) | **2.92x** (4.84x) | pass |
| postgres time-to-ready, first starts after the pull (3.12 s) | <= 3x corrected | 1.41x (**2.49x**) | 2.87x (**4.66x**) | 2.69x (**4.45x**) | **fail** in rewrite and rewrite-fxsave |
| postgres time-to-ready, steady (3.07 s) | <= 3x corrected | 1.40x (**2.47x**) | 1.75x (**2.85x**) | 1.59x (**2.64x**) | pass |

- The flush rows compare two Windows figures, so no CPU correction applies.
- The fsync rows use the container's mean op time: 4.62, 3.14 and 3.12 ms (native, rewrite, rewrite-fxsave), against a flush set mean of 3.07, 3.11 and 2.97 ms.
- Native's 1.50x comes from two of its three runs (1.55x and 1.50x; the first run was 1.05x). The rewrite modes are 1.01x to 1.05x, which matches results 3b (1.03x to 1.22x).
- Linux runsc takes 0.15 ms per fsync on its runner.
- Postgres time-to-ready, host wall in seconds, three runs each:
  - First starts after the pull: native 5.10, 4.41, 4.14; rewrite 8.95, 9.55, 5.18; rewrite-fxsave 8.87, 8.38, 6.57.
  - Steady: native 4.02, 4.29, 4.35; rewrite 4.67, 5.38, 5.40; rewrite-fxsave 4.84, 4.88, 5.40.
  - Linux runsc: 3.39, 3.12, 3.11 after the pull, and 3.03, 3.08, 3.07 steady.

### The failing rows: why

The first two starts in the rewrite modes take 8.4 to 9.6 s; the third and the steady starts take 4.7 to 6.6 s. Inside the container, initdb plus server start takes 6.8 to 7.5 s in those two runs, against 3.5 to 4.1 s later. This is the first-run effect of results 3b, and pgstart in the same run shows its cause (next section): the disk is still writing back the pulled images. appspeed pulls five images, about 1.5 GB, right before the first postgres start, so the first starts catch the write-back. Native was not hit this time (5.10 s, then 4.41 s), either because its runs started later in the drain or because the drain was shorter.

## The first runs after a pull: write-back of the pulled image

Postgres start, host wall in seconds, 7 runs per round (pgstart, same run):

| round | runs | median | first run over the median |
|---|---|---|---|
| rewrite-fxsave, plain (the control) | 12.37 11.90 8.45 8.21 8.45 8.05 8.28 | 8.45 | +3.9 s, and run 2 +3.5 s |
| rewrite-fxsave, 120 s idle after the pull | 9.28 8.26 8.11 8.12 8.16 8.14 8.08 | 8.14 | +1.1 s |
| native, 120 s idle after the pull | 7.30 6.74 6.80 6.78 6.63 6.79 6.74 | 6.78 | +0.5 s |
| rewrite-fxsave, profiled from the first engine | 13.85 9.27 9.05 8.31 8.52 8.71 8.42 | 8.71 | +5.1 s |
| Linux runsc | 2.69 2.75 2.71 2.62 2.65 2.61 2.72 | 2.69 | none |

With an idle wait after the pull, the slow first runs are gone. All that is left is about 1 s on the first run, the cost of a cold engine: an engine restart without a pull shows the same (results 3b). So the cost follows the time since the pull, not the run's place in the sequence.

The disk counters (`typeperf`, once a second) show the mechanism:
- A round that starts its runs right after the pull begins with 67k to 74k dirty cache pages, about 300 MB of the pulled image not yet on disk.
- Those pages drain over the next 16 to 24 s.
- While they do, CPU falls to 4 to 7 % around the 8 s mark, so the run waits on the disk. In the control, 39k pages were still dirty at 20 s, which is why its second run was slow too.
- After the 120 s wait, both idle rounds start at 0 dirty pages.
- During the wait itself, the drain takes 16 to 20 s (from 72k and 88k pages), with the CPU idle.

The profiled first engine shows where the time goes. Per-run counters come from consecutive memdumps:

| run | `FlushFileBuffers` calls | their time | ms per call | text patched for the first time |
|---|---|---|---|---|
| 1 | 1060 | 4530 ms | 4.27 | 578, 2233 ms |
| 2 | 1060 | 812 ms | 0.77 | 570, 954 ms |
| 3 | 1057 | 997 ms | 0.94 | 562, 949 ms |
| 4 | 1057 | 582 ms | 0.55 | 562, 943 ms |

- initdb syncs every file it writes: about 1060 flushes per start. In run 1, each one queued behind the write-back and took 4.3 ms instead of 0.6 to 0.9 ms. That is +3.9 s.
- First-time text patching added +1.3 s in run 1. That is the cold engine, and it is the 1 s that is left after the idle wait.
- Together they make the +5.1 s of run 1.

No contained fix exists in the Sentry. The flushes are the guest's own (initdb's), and the queue behind them is the host disk catching up on writes that the pull has finished. Linux runsc on its runner shows no first-run effect.

Not built: an engine-side flush of the pulled layers would move the cost into the pull, not remove it. A benchmark-side wait for the write-back, which pgstart's `Idle` option does, changes what is measured, so it is the owner's call: the gated rows stay as they are.

### A hang after the idle wait

The fifth round (`rewrite`, `Idle=120`) did not finish. After the wait, the memdump ran: the engine was alive, with no ended watch and a working set down from 690 MB at peak to 370 MB. But the first `podman run` never reached the API service (no request in its log), and `run-as-standard-user` killed the round after 2400 s. The other two idle rounds ran normally. The cause is not known; node `platform-engine-hang-after-idle` holds it.

## Still unmeasured

- **The dev VM**: the fsync threshold is set for "CI and dev VM", and the coordinator measures the dev VM separately. Everything here is CI.
- Postgres time-to-ready when the Windows CPU is the slower one, under the corrected gate. In 3c the CPU-loop ratio was 1.28x to 1.63x; there the correction lowers the factor, while here it raised it from 1.4x to 2.9x raw to 2.5x to 4.7x.

## Changes

- `tools/windows/podman/winflush.ps1`: the flush set, shared by `apps-run.ps1` and `pgstart-run.ps1`.
- `tools/windows/podman/apps-run.ps1`: flush sets around each `fsync.sh` run; the old flush loop is gone.
- `tools/windows/bench/apps/set.txt`, `fsync.sh` entry, new `pgsteady.sh`; `postgres.sh` without pg_test_fsync.
- `tools/windows/bench/apps-table.py`: per-run flush ratios, the steady row, and a main guard so the check can import it.
- `tools/windows/bench/stage2-check.py` and its step in `appspeed-table`; `table.md` and `check.md` upload even on FAIL.
- `tools/windows/podman/pgstart-run.ps1` (`-Idle`, `-ProfFirst`), the `pg_modes` syntax in windows-profile, and `pgstart-table.py` rows for the extra labels.

## Dev VM: durable write (2026-12-01)

Verdict: on the dev VM one container fsync costs 2.26x (fdatasync) and 2.12x (fsync) a plain Windows flush on the same disk, above the 2x limit; the gap is inside the host flush, not in opening files.

Build dev-043e401f (gvisor-windows 45b330f1a), rewrite-fxsave, `pg_test_fsync -s 2` in postgres:16 on a volume, five rounds, each between two Windows flush sets (`winflush.ps1`), ratio against their mean:

| round | flush ms | fdatasync ms | fsync ms | fdatasync / flush | fsync / flush |
|---|---|---|---|---|---|
| 1 | 12.5 | 24.2 | 19.2 | 1.94 | 1.54 |
| 2 | 11.3 | 25.5 | 24.0 | 2.26 | 2.12 |
| 3 | 8.6 | 25.4 | 24.1 | 2.94 | 2.79 |
| 4 | 9.1 | 17.8 | 16.9 | 1.97 | 1.86 |
| 5 | 8.8 | 25.4 | 37.2 | 2.90 | 4.24 |

Host-call counters (`GVISOR_PROFSTATS`, one run, deltas of two memdumps): FlushFileBuffers 1783 calls, 16.1 ms each; open by ID 6745, 0.34 ms; CloseHandle 0.11 ms; WriteFile 0.12 ms; write-time set (noteOwnWrite) 0.06 ms. The same disk from PowerShell: plain flush 7.5-18 ms, data-only flush (`NtFlushBuffersFileEx`, FLUSH_FLAGS_FILE_DATA_SYNC_ONLY) 7-8 ms. Likely cause: each write sets the write time, so each flush also commits a metadata change.

The owner decided to build the data-only flush for fdatasync, no write-time set per write, and a cache of host write handles together (ADR 0032, results 3f), then the further speed levers: patch results kept across starts, idle memory returned, an unwatched engine store.
