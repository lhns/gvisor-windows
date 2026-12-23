# 0052. Merge speed gate: against the last release's engine on the same runner

- Status: Accepted (owner decision, 2026-12-07; bounds and the VOID limit chosen with Fable from the runs of results 3ze)
- Date: 2026-12-07

## Context
- `tools/windows/bench/stage2-check.py` judged every appspeed row on its raw factor against gVisor on Linux (runsc systrap) of the same run, with the owner's limits (results 2y, 3d). Windows and Linux run on different GitHub runners, and their CPUs vary: with a Windows EPYC 7763 against a fast Linux runner the CPU-loop ratio was 1.73-2.28x, and good code got 6 FAIL (runs 47569271385, 47722858174; the v0.3.0 column fell by the same factor). The same commit passed at 1.41x (47740099161).
- Dividing by the CPU-loop ratio is no fix: results 3za's regression (every `podman run` 1.7 s longer) looked like 2.2-2.6x CPU-corrected, inside the limit.
- Two columns on one runner, interleaved, compare well: results 3za found that regression that way (`label@SHA` columns).

## Decision
- Two gates, chosen with the `gate` input of windows-profile (`merge`, the default, or `release`); `stage2-check.py --gate`.
- **Merge**: in each mode, a column of this commit (label `<mode>`) and one of the last release's engine (label `base-<mode>`, runsc.exe built from the commit in `tools/windows/bench/baseline-ref`), interleaved on the same Windows runner, the order flipped from mode to mode. A gated row passes while its slowdown, candidate over baseline (rates: baseline over candidate), median of 3 each, stays within the row's bound in `MERGE_ROWS`. A missing value fails.
- The baseline stays fixed for a release cycle (v0.7.0 = a85a9d5d9 now), so slow drift adds up against it; it moves when a release ships.
- Bounds: per row, max(1.10, 1 + 2 x the worst slowdown either way between identical engines in two columns), rounded up to 0.05; a row whose bound would be above 1.5 is printed but not gated. Calibrated in results 3ze on same-code pairs, 20 for the ten rows of run 47388294381 and 13 for the rest (runs 47316220106, 47337248294, 47388294381, 47836437244):
  - gated: pgbench_tps_ro 1.10, pgbench_tps_async 1.20, fsync_wall 1.10, pg_start 1.25, postgres_wall 1.10, pgsteady_in 1.35, pgsteady_wall 1.40, pgsteady_ovh 1.35, java_version 1.45, javac_check 1.35, javac 1.30, jshell 1.40, java_threads 1.25, java_gc30 1.10, java_wall 1.15, node_loop 1.25, node_wall 1.50, python_ovh 1.25, redis_set 1.15, redis_get 1.25, cpu_loop 1.30, cpu_wall 1.20;
  - reported only: pgbench_tps, fsync/fdatasync over flush, dd_dsync_200, pgbench_init, pgready_in, pgready_wall, java_run, node_start, node_ovh, python_start, python_work, python_wall, redis_wall, cpu_ovh.
- **Overhead rows** (`ovh`): per run, the host wall time of the `podman run` less the steps timed inside it (python: start and work; pgsteady: time-to-ready; node, cpu likewise), median of 3. A fixed cost per `podman run` is diluted in the ratio of a long row and drowned in the noise of a short wall row; with the inside time taken out it is the whole signal. No new measurement: the rows derive from values the job already records.
- **VOID**: a run whose native column runs the CPU loop more than 1.5x slower than Linux runsc (the baseline's in a merge run, the candidate's in a release run) is VOID, neither pass nor fail, and is rerun. The job fails with a VOID error, so it is not read as a pass.
- **Release**: the raw limits against Linux runsc as before (results 2y, 3d), with the v0.3.0 column; in a merge run they are printed for information.

## Consequences
- Runner CPU differences cancel out of the merge gate. Results 3za's regression (+1.7 s per `podman run`) fails it on python_ovh (2.0-2.4x) and pgsteady_ovh (1.65-1.81x), while every same-code pair passes (results 3ze); its wall rows alone would not (python_wall and redis_wall are too noisy to gate, pgsteady_wall 1.15-1.28x, cpu_wall 1.11-1.13x).
- First runs (results 3ze), this branch against v0.7.0: 47859932395 VOID on a 1.89x runner, where the raw release table had 6 FAIL on good code; its rerun 47878818749 PASS on a 1.02x runner, gated rows 0.94-1.09x.
- A merge run has six legs (about 90 minutes) instead of four (v0.3.0's leg alone took about 100).
- Bounds come from noise, not from what matters to users: a small slowdown on a noisy row (fsync, the java test program, node start, python start) passes. 13-20 pairs is a small sample, and some margins are thin (the VOID demo run had redis_set 1.14x against 1.15); a same-code FAIL later means the row's bound is recalibrated with that run added, not that the rule changes.
- A new release must set `baseline-ref`; a release whose speed moved should get new bounds only from a new baseline-vs-baseline calibration.

## Note, 2026-12-23: the merge gate's runner check (owner)
- **Problem.** The VOID rule compared the baseline's CPU loop on the Windows runner with Linux runsc's on the Linux runner, and the two jobs land on pools with different CPUs. An old Windows CPU (EPYC 7763, Xeon 8370C) with a new Linux one made merge runs VOID at 1.53 to 1.84x, every one with 0 FAIL (50835090285, 50850786201, 50889520356, 51067369216, 51151718755, 51164619413), although the merge comparison runs both engines on the same Windows runner and never involves Linux.
- **Change.** In the merge gate the runner is judged by itself: the baseline's native CPU loop against the median of past runs on the same Windows CPU model (`WIN_CPU_REF` in `stage2-check.py`, rebuilt with `gate-calibration/winrunner.py`), VOID above 1.25x of it (models spread up to about 1.12x of their median). A CPU model without a reference falls back to the Windows/Linux ratio until one is added. The release gate keeps the ratio, since it judges raw values against Linux runsc.
- **Check.** On the six VOID runs' data the new rule passes all six (0.99 to 1.07x of their models); the base-native CPU loop raised 1.4x is VOID (1.50x), and an unknown model falls back to the ratio (`stage2-check.py` on the runs' downloaded artifacts).
