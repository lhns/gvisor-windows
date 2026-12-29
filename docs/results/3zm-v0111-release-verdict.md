# 3zm: v0.11.1 release verdict

Verdict: AB_PENDING

Details:
- **The fix:** v0.11.1 is v0.11.0 plus the fix of 3zl. The stubs' debugger loops wait without a timeout; stubs in a CPU job keep their 100 ms polls.
- **The release gates (second round, on 3ef4b4f):** every gate is green on the first attempt. No gated check went from pass to fail against v0.11.0.
- **cleanstorm:** round 700, now a gate, stalled in 0 of 3 legs; round 1,400 stalled in 0 of 3 legs too.
- **The first round failed and was fixed first:** the first candidate (8cbfc90, hotfix 06c2c94e84) made a container start about 2x slower while another container's busy processes held the CPUs. oom cpu-shares-all failed 3 of 3, with an A/B against v0.11.0's engine. The owner chose to fix it first.
- **Default containers:** AB_DETAILS

App check on the owner's PC (rewrite-fxsave, the only fxsave coverage; 2026-12-29, candidate exe from ci 52585339330; sandbox appcontainer): PASS on every APP TIME row, no Defender detection.
- Healthcheck 33 s and healthcheck burst 114 s, against 87 s and 171 s on v0.11.0.
- Engine idle at 161 MB private.
- The first candidate's check (exe of ci 52171715297) also passed: healthcheck 38 s, burst 150 s, postgres container restart 12 s (v0.11.0: 53 s).

Builds: the gates ran on podman-portable `release-v0111` 3ef4b4f5dc, pinning gvisor-windows hotfix-v0111 a09466bac974625991d6d82e3feaa738eafae3ec. That engine is v0.11.0's 370605f79f plus 3zl's commits: debugger loops without a timeout outside CPU jobs, idlefork gate, DialUnix shutdown fix. The branch is the v0.11.0 tag fb17fc4 plus:
- the pin;
- cleanstorm round 700 gated, round 1,400 info only;
- the oom start gate (`cpu-shares-*-start`, at most 5 s);
- docs/limits.md.

A docs-only commit on top (c87a995, `docs/limits.md`) states the round-1,400 stall below the commit edge (below).

**FP mode in CI:** the runners' OS enables XSAVE, so every leg labelled rewrite-fxsave ran xsave (ADR 0056); only the app check covers fxsave.

## What is fixed in v0.11.1

- **The engine no longer stalls or gets stuck at about 700 busy execs** (gw:platform-commit-edge-stuck-engine, results 3zl).
  - The cause was the debugger loop of every stub, idle ones included: it woke every 100 ms. At about 1,400 stubs those wakeups filled the Go scheduler's run queue ahead of the containers' work.
  - The loops now wait without a timeout. Stubs in a CPU job (`--cpus`, `--cpu-shares`) keep the 100 ms polls; without them, a container start under a busy job took 12 to 25 s.
  - cleanstorm round 700 is gated from this release on. In v0.11.0, 8 of 9 legs stalled there and 1 stayed stuck.
- **runsc no longer crashes on a Unix socket dial while init exits** (DialUnix shutdown fix). That nil dereference took runsc down after SIGTERM in v0.11.0's stuck leg 160553504531.
- **The slower healthcheck on the owner's fxsave PC is gone.** It took 33 to 38 s with the candidates, against 87 s on v0.11.0 and 52 s on v0.10.0. It had already not reproduced in isolation (pp:engine-win-healthcheck-slower-fxsave, closed).

## Known issues (remaining)

- **Busy guests still slow the engine** (gw:platform-busy-guest-engine-share): with guest threads spinning on every CPU, the Sentry's answers can be up to 100-fold slower in some runs (idlefork).
- **Round 1,400 at the host-commit edge** (about 1,400 busy execs, about 2,600 engine processes, 16 GB machine): reported, not gated.
  - On the released build, 0 of 3 legs stalled.
  - On the first hotfix build, 1 leg of the gate run stalled at 82% of the commit limit (27.6 of 33.8 GB, so not only at the edge) and recovered.
  - In 3zl's runs, 1 of 9 legs stalled at the edge and recovered.
- **Another program that takes the host's commit to the last page still ends the engine** out of memory.
- **A rare exec that never returns** (gw:platform-exec-never-returns-rare): not seen in these gates.
- **API hang after `podman cp`, seen once** (pp:engine-win-api-hang-after-cp): not seen since.
- **ClickHouse's self-check:** exit 246 unless ptrace is refused. The workaround passes in all three Windows modes; the Linux hard job still lacks the profile (test gap).
- **Slower than Linux:**
  - .NET start 2 to 3x;
  - ClickHouse's first start about 22 s;
  - healthcheck probes, most in the rewrite modes;
  - the Linux engine's teardown CPU (owner decision engine-teardown-cost-decision).
- **Unrewritten `%fs`, compose output cut, the Windows CPU cap overshoot:** as in v0.11.0 (3zk).

## Correctness (CI), second round on 3ef4b4f

| repo | gate | run | result |
|---|---|---|---|
| podman-portable (3ef4b4f, pin a09466bac9) | ci, 3 modes + Linux, version v0.11.1-ci (upgrade test ran) | 52585339330 | pass |
| | workloads all, 3 modes (cleanstorm with round 700 gated, netloop, oom with the start gate) | 52585358322 | pass, 45 jobs |
| | workloads hard (native, rewrite, rewrite-fxsave, stock) | 52585364143 | pass, 79 jobs |
| | workloads hard, Linux engine (exe of 52585339330) | 52624496468 | HARDLINUX_PENDING |
| | workloads-agent-workspace | 52585370095 | pass, 29 jobs |
| | isolation-probes | 52585351029 | pass |
| gvisor-windows (hotfix-v0111 a09466bac9) | ci, merge speed gate against 370605f79f, idlefork, oom, cleanstorm (the hotfix's own gates) | 52557725407, 52557731979, 52557738173, 52557764911, 52557770926, 52557777487 | pass |
| | release speed gate and stress, 60 min, native and rewrite, tripwire on and off | 52585331287 | pass: 0 FAIL; 197, 203, 206 and 210 runs, 0 hangs, 0 engine-start failures |
| | default containers (no CPU flags), start under a busy container, both engines on one runner | 52601217278 | AB_PENDING |

### oom: container start under a busy container (the first round's regression)

| leg | `cpu-shares-cpu0-start` (2 busy) | `cpu-shares-all-start` (8 busy) | cpu-shares-all A/B ratio |
|---|---|---|---|
| native | 0.67 s | 2.81 s | 0.55 |
| rewrite | 0.91 s | 1.04 s | 0.44 |
| rewrite-fxsave | 0.44 s | 0.57 s | 0.46 |

Every row passes. The start rows are gated at 5 s; on 06c2c94e84 the start took about 12 s. The ratio rows want 0.35 to 0.65.

### cleanstorm

| leg | worst info answer, rounds 200 / 400 / 700 / 1,400 | stalls |
|---|---|---|
| native | 0.27 / 0.34 / 0.38 / 0.93 s | none |
| rewrite | 0.38 / 0.52 / 0.45 / 1.51 s | none |
| rewrite-fxsave | 0.29 / 0.29 / 0.36 / 0.52 s | none |

0 engine deaths in rounds 200 to 700, and 0 at round 1,400. netloop passes in all three modes.

### Row by row against v0.11.0

Every check of every job by mode, ungated (info) checks included, against v0.11.0's gate runs (51879319121, 51879324849, 51928543139, 51879330763, 51879310781):
- **No gated check went from pass to fail, and none was dropped.**
  - workloads all: 405 checks before, 417 now. The 6 new oom start rows pass. Ungated rows moved: the AVX-512 rows ran in native this time (runner CPU), and two sqlite rows went from info-FAIL to info-PASS.
  - hard: 348 checks, identical.
  - agent-workspace: 135, identical.
  - isolation table: identical row by row.
  - hard Linux: HARDLINUX_PENDING.

## Speed (CI)

windows-profile 52585331287, gate=release, median of 3, raw factor against Linux runsc in the same run.
- Result: **0 FAIL**.
- Runner check 0.99x. Both runners were AMD EPYC 9V45 this time.

| measure | native | rewrite | rewrite-fxsave (xsave) | limit | v0.11.0 (3zk) |
|---|---|---|---|---|---|
| pgbench -S, % of runsc | 118% | 110% | 105% | >= 50% / 33% | 126 / 110 / 107% |
| TPC-B synchronous_commit=off, % of runsc | 109% | 101% | 98% | same | 91 / 80 / 80% |
| one container fsync / Windows flush | 0.98x | 0.99x | 1.00x | <= 2x | 1.03 / 1.04 / 1.07x |
| one container fdatasync / Windows flush | 0.52x | 0.50x | 0.50x | <= 2x | 0.51 / 0.53 / 0.52x |
| java -version, x runsc | 2.71x | 3.29x | 3.71x | <= 10x | 5.62 / 4.88 / 5.00x |
| javac (Check.java / test program), x runsc | 1.80 / 1.77x | 1.58 / 1.64x | 1.78 / 1.91x | <= 10x | 2.21/2.05, 2.07/2.08, 2.07/2.03x |
| jshell, x runsc | 1.65x | 1.82x | 1.76x | <= 10x | 2.26 / 1.96 / 2.01x |
| test programs (threads / LongStream), x runsc | 1.76 / 3.97x | 1.58 / 2.59x | 1.73 / 2.59x | <= 10x | 3.50/4.95, 3.30/2.76, 3.13/2.89x |
| postgres time-to-ready, steady, x runsc | 1.71x | 1.85x | 1.93x | <= 3x | 2.09 / 2.07 / 2.22x |
| postgres first start after the pull (reported) | 3.37x | 3.71x | 3.49x | not gated | 2.66 / 3.48 / 2.47x |

pgstart (same run, median of 14): 6.42 / 6.89 / 6.71 s against 1.69 s for Linux runsc (3.80 / 4.08 / 3.97x). In v0.11.0 it was 5.33 / 5.63 / 5.67 s against 2.77 s. Not gated; the Linux side got faster again.

The ratios moved with the runners, as in 3zk. The same-runner merge gate of the hotfix against v0.11.0's engine, 52557731979, has 0 FAIL.

## The first round (8cbfc90, hotfix 06c2c94e84)

| gate | run | result |
|---|---|---|
| ci, isolation-probes, hard, hard Linux, agent-workspace, extra cleanstorm | 52171715297, 52171719364, 52171726771, 52207129994, 52171730089, 52171733584 | pass, all equal to v0.11.0 check by check |
| workloads all | 52171723307 | **red**, see the three rows below |
| └ oom cpu-shares-all, 3 of 3 modes | | **real regression of the hotfix** |
| └ testcontainers native | | infra: Maven download on the host; rerun 52208320095 green |
| windows-profile release gate | 52171711467 | **red: 3 FAIL**, see the breakdown below |
| └ release gate rerun | 52208750828 | 0 FAIL |
| └ stress | 52171711467 | pass, 0 hangs |

**The oom regression:**
- Container B's `podman run -d` took about 12 s while A's 8 busy processes ran, so A's 30 s ended before the measuring window closed.
- A/B on the same branch at the same time:
  - 52207564335 (v0.11.0 engine): pass 3 of 3, the section 25 to 36 s;
  - 52207574510 (hotfix): fail 3 of 3, 48 to 63 s.
- Fixed in a09466bac (node gw:platform-kill-waits-for-exit) and gated since by `cpu-shares-*-start`.

**The 3 FAIL in 52171711467:** postgres steady times runsc, from the runner pair.
- The Windows times matched v0.11.0's, while Linux runsc dropped from 2.81 to 1.68 s.
- The v0.3.0 control was over the limit too.
- The rerun 52208750828 has 0 FAIL, with Windows times as before and Linux runsc at 2.87 s.

**cleanstorm in the first round:** round 700 stalled in 0 of 6 legs. Round 1,400 stalled in 1 of 6, the rewrite leg of 52171723307: classed other at 82% commit (27,567 of 33,768 MB), and it recovered.

## Open

- Busy guests slowing the engine (gw:platform-busy-guest-engine-share).
- The remaining issues as in 3zk: the rare exec hang, the API hang after cp, ClickHouse's self-check and its Linux test gap, the compose output cut, the slowdowns against Linux.
