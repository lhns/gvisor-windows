# 3zj: v0.10.0 release verdict

Verdict: one gated leg is red: at cleanstorm's round 700, the host-commit edge, the engine stayed stuck (3 of 11 legs, 1 gated), cause not found; every other gate is green, one after a rerun; speed 0 FAIL, 60-min stress no hang; v0.9.0's exec-load livelock is fixed; the wedge ships as a known issue.

Details: rounds 200 and 400 pass in all 11 cleanstorm legs on this engine; at round 700 the engine stayed stuck in 3, one classed livelock (the gated red) and two classed memory (not gated). The rerun gate is limits-linux: a CPU-cap reading of 0.446 against a floor of 0.45, then 0.502. The vDSO clock-read livelock behind v0.9.0's exec-load freeze is fixed (ADR 0071, 0072).

App check on the owner's PC (rewrite-fxsave, the only fxsave coverage; 2026-12-24, candidate exe from ci 51232165928, fresh store; engine log: FP state fxsave, 512 bytes, mask 0x0; sandbox appcontainer): PASS, exit 0, no Defender detection. Java 281 s (including the first pull), postgres ready 245 s (including the pull), pgbench init / read-write / read-only 18 / 23 / 23 s, postgres after a container restart 18 s, engine restart 13 s then postgres ready 27 s, the port before and after both restarts, nginx 70 s and 6 s after a restart, healthcheck 52 s, healthcheck burst 140 s. Engine memory: 421 MB private at the end, 166 to 168 MB after 60 to 180 s idle (v0.9.0: 338 MB, 167 to 169 MB).

Builds: podman-portable 68be9593ca (main), pinning gvisor-windows de51ae726f. gvisor-windows `windows` at the gates was 49885556d8: de51ae726f plus bench, workflow and doc changes only (`git diff --stat de51ae726f..49885556d8` touches `.github/workflows/windows-profile.yml`, `tools/windows/bench`, `docs`), so the engine under test is the pinned one. The owner decided on 2026-12-24 to release with the cleanstorm round-700 wedge as a known issue, and re-confirmed it the same day with the corrected count (3 of 11 legs stuck, likely linked to the commit-failure change).

**FP mode in CI:** as in 3zi, the runners' OS enables XSAVE, so every leg labelled rewrite-fxsave ran xsave (ADR 0056); the fxsave path is covered only by the app check.

## Known issues (for the release notes and podman-portable docs/limits.md)

- **Host commit exhaustion** (gw:platform-stub-commit-per-process, ADR 0074 in design): when the host's commit (RAM plus page file) runs out, from containers, the engine or any other program, the Windows engine fails out of memory and restarts. An exec storm reaches that limit on a 16 GB machine at about 700 busy execs (about 1,250 engine processes); before that point fork/exec in containers get ENOMEM and a process without memory is killed.
- **Stuck engine at the host-commit edge** (new in this release's gates): at the host-commit edge (about 700 busy execs, about 1,250 engine processes, on a 16 GB machine) the engine can stop answering and stay stuck: no error, no automatic restart. Run `podman-portable stop` and start again. In CI, round 700 of cleanstorm (700 execs whose cleanups fire together, about 1,250 engine processes alive) stayed stuck in 3 of 11 legs on this engine (below); the owner first decided on the gated count (1 red in 7) and re-confirmed with this one.
- **Unrewritten `%fs` sites, all modes** (gw:platform-fs-unrewritten-sites-silent): sites the patcher leaves unrewritten (JIT or other writable-executable memory, lazy anonymous text, data-like gaps, encodings it cannot decode) run with base 0; how often real programs hit one is not measured.
- **Compose output cut** (workloads-compose-output-cut): `compose up --abort-on-container-exit` sometimes shows only the first lines of a container's output although the container wrote all of it. Not seen in this release's gates.
- **A rare exec that never returns** (platform-exec-never-returns-rare): once in 38 acceptance runs of v0.9.0, an exec printed its output and never returned; the engine stayed healthy. The acceptance now snapshots the engine on such a timeout (ops-acceptance-exec-timeout-snapshot); not seen in this release's gates.
- **ClickHouse exits with code 246 unless ptrace is refused** (gw:platform-guest-reads-patched-code): the workaround in docs/limits.md, a seccomp profile without ptrace, passes in all three Windows modes. On the Linux engine the hard-app job still does not stage the profile, so those rows fail there as a test gap (ci-linux-clickhouse-noptrace-profile).
- **Warm start of a large program swings** (about 7.6 s or 11 to 14 s for ClickHouse; open).
- **The Windows CPU cap overshoots** over short windows (accepted).

## What is new since v0.9.0

gvisor-windows (e0f430af0d..de51ae726f):
- **The vDSO clock-read livelock behind v0.9.0's exec-load freeze is fixed** (it hit at about 500 or more API execs in 5 minutes): cleanstorm's rounds of 200 and 400 execs pass in every leg. Round 700, at the host-commit edge, can still leave the engine stuck (known issues). The clock update now runs outside the vDSO's write window (ADR 0071). A guest's vDSO clock read gives up on a held write after a bounded number of retries and asks the engine instead (ADR 0072).
- **Less host commit per process.** The stub area is committed on demand. Shared veneers overflow into a reserved range when their area is full (ADR 0073), so cached patches stay reused past about 400 processes. Stacks fault in 64 KiB on Windows. An idle process now costs 2.2 MB (native) to 3.5 MB (rewrite modes), down from 4.1 to 5.7 MB in v0.9.0.
- **Out of host commit fails only the guest.** fork, clone and execve get ENOMEM when a stub cannot start, and a fault whose memory cannot be committed kills its thread group. Before, the Sentry panicked.
- Reading `/proc/meminfo` no longer recreates released memory-file extents. It used to commit 2 MiB each and, out of commit, panic the engine.
- A fast length path in the code scan (ADR 0068): ClickHouse's first-time patching went from 21 s to 8 s.
- Merge speed gate (tooling, not in the engine):
  - The runner check judges the Windows runner by its own CPU loop against its CPU model's reference (note in ADR 0052, owner 2026-12-23).
  - The known-slowdown exceptions were removed after a recheck: none changed a verdict in 21 merge runs against v0.9.0.
- The acceptance harness snapshots the engine before it kills a timed-out exec (test hook).

podman-portable (acda31ff46..68be9593ca):
- New pins of the engine above.
- cleanstorm became a regular gate in the workloads `all` set (exec bursts of 200, 400 and 700 whose cleanups fire together). It gates:
  - no-livelock in every round;
  - no-wedge, no-starvation and no-engine-death in rounds 200 and 400.
  - Round 700 sits at a 16 GB runner's commit limit; its wedges and deaths are reported, not gated.
- The acceptance takes an engine snapshot on an exec timeout (ci/exec-timeout-snapshot.ps1).
- docs/limits.md: the freeze is marked fixed, with the host-commit cost per process and the exhaustion entry.

## Correctness (CI)

| repo | gate | run | result |
|---|---|---|---|
| podman-portable (68be9593ca, pin de51ae726f) | ci, 3 modes + Linux, version v0.10.0-ci (upgrade test ran) | 51232165928 | pass after one rerun: limits-linux `cpu-cap-4-0.5` read 0.446 cores (band 0.45 to 0.55) on attempt 1 and 0.502 on attempt 2; 29 jobs, every Windows acceptance leg green, upgrade and upgrade-linux pass |
| | Linux CPU-cap repeats (before the gates) | 50817320627 (15 repeats, an earlier pin), 51216904412 (10 repeats, this engine) | every gated row in every repeat; cpu-cap-4-0.5 median 0.480 in 51216904412 |
| | workloads all, 3 modes (now includes cleanstorm) | 51232176506 | **red**: cleanstorm (rewrite) no-livelock at round 700 (below); 41 other jobs pass |
| | cleanstorm repeats, 3 modes × 2 (exe of 51232165928) | 51256994558, 51257000885 | 6 of 6 jobs pass; at round 700, 2 legs stayed stuck but were classed memory, so not gated (below) |
| | workloads hard (native, rewrite, rewrite-fxsave, stock) | 51232182376 | pass, 75 jobs |
| | workloads hard, Linux engine (exe of 51232165928) | 51241810968 | pass, 24 jobs |
| | workloads-agent-workspace (claude, opencode, pi, cline, hermes; 3 modes) | 51232188354 | pass, 29 jobs |
| | isolation-probes | 51232171147 | pass: no new gap |
| gvisor-windows (engine de51ae726f) | ci, podman-acceptance-linux, build (push of de51ae726f) | 51206360136, 51206360164, 51206360020 | pass |
| gvisor-windows (49885556d8) | ci, build (push) | 51232130619, 51232130177 | pass after a rerun: runsc / run (rewrite-fxsave) lost its runner ("hosted runner lost communication") on attempt 1 and passed on attempt 2 |
| | stress, 60 min, native and rewrite, tripwire on and off | 51232193555 | pass: 191, 191, 206 and 191 runs, 0 hangs, 0 engine-start failures |

### The red leg: cleanstorm rewrite, round 700

Job 158262008479 (workloads 51232176506). In rounds 200 and 400 every gated check passed: the worst info answer was 0.32 s and 1.23 s, with 0 starved views and 0 engine deaths.

Round 700:
- **Execs and stall:** 700 execs, 0 failed; about 1,250 stub processes were alive at the peak of the cleanups. `podman info` stopped answering about 4 minutes after the burst.
- **Commit:** the host was at 33,621 of 35,564 MB (94.5%), with the page file growing from 19.3 GB to 35.6 GB within 3 minutes. That is 165 MB short of the 95% at which the script calls a stall "memory", so it was classed livelock.
- **CPU:** stubs took 3.91 cores and runsc 0.05, with runsc's threads Ready. Every process was at BelowNormal priority.
- **Hot threads:** 0 were polling an odd vDSO count, so this is not the clock-read spin that ADR 0071 and 0072 fixed. The hot threads sat at the same code offsets in several processes, reading a word that changed between reads; a guess is the guest's own work, such as the 700 cleanup processes starting at once.
- **Sentry stacks** (memdump at the stall):
  - 9,479 goroutines, 1,734 of them runnable.
  - 621 goroutines are queued on the calibrated clock's lock behind the clock updater, which waits for it before the vDSO write window opens, as ADR 0071 intends.
  - At that moment the Sentry was starved of CPU rather than blocked on a lock. That describes the stall, not its cause, which is not found.
- **No recovery:** 9 minutes later the stubs were idle (0.12 cores) and runsc used 1.12 cores, but info and exec still timed out after 120 s. The script stopped the engine; `engine-alive-at-end` passed only after that stop.

Round 700 on this engine (de51ae726f), every leg with a result: the proof run 51220560744 (rewrite, rewrite-fxsave; native lost its runner), the gate run (3 legs) and the repeats (6 legs):

| outcome at round 700 | legs | jobs |
|---|---|---|
| no stall | 3 | 158209424831, 158262008593, 158329880675 |
| memory stall, engine answered again within 240 s with the holder container running | 3 | 158209424922, 158262008579, 158329900981 |
| memory stall, answered again with the containers gone (`can only create exec sessions on running containers`) | 2 | 158329880652, 158329901045 |
| **stuck: info and exec still timed out 240 s after the window; the script stopped the engine** | **3** | **158262008479 (classed livelock: the gated red), 158329880559 (rewrite-fxsave), 158329900909 (rewrite), both classed memory (commit at 98.6% and 98.9%), so not gated** |

- In the two memory-classed stuck legs the picture at the stuck probe was the same as in the red leg: stubs at 3.92 and 4.04 cores, runsc at 0.00.
- Rounds 200 and 400 passed in all 11 legs.
- **Earlier builds:** 28 cleanstorm legs on earlier builds (2026-12-20 to 2026-12-22, logs still available) had a result; 16 of them stalled at round 700, and each answered again within 240 s, 12 of those with the containers gone; none stayed stuck. This engine adds "out of host commit fails only the guest" (80a4f03e07) and the meminfo fix: the engine no longer panics and restarts at that edge. Whether that turned some restarts into stuck engines is not shown; the counts fit it, and node platform-stub-commit-per-process (ADR 0074) carries it.

**Not a regression since v0.9.0.** cleanstorm was red in 6 of 6 completed jobs on v0.8.0 and on v0.9.0's candidate engine (50618261534, 50618266310, 50618269967, 50628006371; node platform-stub-spin-under-exec-load), through the vDSO clock-read spin. v0.9.0 had no cleanstorm gate.

### Row by row against v0.9.0

Every check of every workload job, by mode, compared with the v0.9.0 gate runs (50420466311, 50420486577, 50425907046, 50420470470), at check level, ungated (info) checks included:
- **No gated check went from pass to fail, and no gated check was dropped.** workloads hard (340 checks), its Linux leg (84) and agent-workspace (135) are identical.
- **New:** the cleanstorm checks (15, 14 pass, the red leg above).
- **CPU feature rows moved with the runner, not the engine.**
  - The AVX-512 vecstate rows ran in rewrite this time and were skipped in rewrite-fxsave, the reverse of v0.9.0.
  - They are skipped where the host CPU lacks AVX-512, and each mode's job lands on its own runner.
  - Every row that ran passed.
- **Ungated sqlite rows:** sqlite-wal-autocommit-share and sqlite-wal-two-writers went from pass to fail in native and rewrite; these concurrency rows vary between runs (3zi saw the opposite move).
- **Isolation table:** identical to v0.9.0, line for line (same gaps, accepted; rule counts 198/124/217).

## Speed (CI)

windows-profile 51232193555, gate=release: appspeed and pgstart, median of 3, raw factor against gVisor on Linux (runsc systrap) of the same run, `tools/windows/bench/stage2-check.py`. Result: **0 FAIL**. Runner check: CPU loop of native over Linux runsc 0.85x (VOID above 1.5x).

| measure | native | rewrite | rewrite-fxsave (xsave) | limit | v0.9.0 (3zi) |
|---|---|---|---|---|---|
| pgbench -S, % of runsc | 154% | 135% | 149% | >= 50% native, >= 33% rewrite modes | 66 / 50 / 50% |
| TPC-B synchronous_commit=off, % of runsc | 151% | 134% | 141% | same | 58 / 50 / 51% |
| one container fsync / Windows flush | 0.96x | 0.96x | 1.05x | <= 2x | 1.03 / 1.01 / 1.03x |
| one container fdatasync / Windows flush | 0.48x | 0.54x | 0.53x | <= 2x | 0.55 / 0.52 / 0.52x |
| java -version, x runsc | 2.57x | 3.14x | 3.71x | <= 10x | 4.43 / 5.14 / 5.43x |
| javac (Check.java / test program), x runsc | 1.37x / 1.36x | 1.33x / 1.41x | 1.27x / 1.34x | <= 10x | 2.25/2.41, 2.16/2.26, 2.10/2.26x |
| jshell, x runsc | 1.32x | 1.37x | 1.30x | <= 10x | 2.02 / 1.90 / 1.94x |
| test programs (threads / LongStream), x runsc | 1.11x / 3.24x | 1.09x / 1.91x | 1.00x / 3.38x | <= 10x | 3.15/3.45, 3.35/2.93, 3.08/3.21x |
| postgres time-to-ready, steady, x runsc | 1.71x | 1.86x | 1.78x | <= 3x | 2.31 / 2.42 / 2.46x |
| postgres first start after the pull (reported) | 2.98x | 3.62x | 2.15x | not gated | 2.99 / 4.34 / 2.94x |

pgstart (same run): container start to pg_isready 5.87 / 6.38 / 6.52 s against 1.71 s for Linux runsc (3.43x / 3.73x / 3.81x, median of 14; not a gated row). In v0.9.0: 6.07 / 6.42 / 6.56 s against 2.62 s (2.32x / 2.45x / 2.51x). pgstart's own CPU loop put this Windows runner at 1.58x Linux runsc.

**The ratios moved because both runners changed again, not mainly the engine.**
- **Runners:** the Windows runner moved from Xeon 6973P-C to EPYC 9V45. Linux runsc got slower: pgbench -S 26,570 to 19,741 tps, TPC-B off 3,781 to 2,729 tps.
- **Control:** the fixed v0.3.0 binary in the same runs moved about as much as this build.

| | v0.3.0 control | native |
|---|---|---|
| pgbench -S | +60% (19763 to 31664 tps) | +73% (17532 to 30321 tps) |
| TPC-B off | +80% (2289 to 4120 tps) | +89% (2184 to 4134 tps) |
| java -version | -27% (56.4 to 41.2 s) | -42% (0.31 to 0.18 s) |

The pgstart ratios rose because Linux runsc's start got faster (2.62 to 1.71 s); the Windows times held or fell slightly.

**Same-runner check:** the merge speed gate (ADR 0052) compares each merge's engine against v0.9.0's (baseline e0f430af0d) on one runner.
- The last engine merge, meminfo-no-extent, had 0 FAIL in native and rewrite (windows-profile 51177511818).
- The first run under the new runner rule, gate-runner-check, also had 0 FAIL (51207827992).

## Open

- The round-700 wedge at the host-commit edge (known issue above): gw:platform-stub-commit-per-process, ADR 0074 in design.
- The rare exec that never returns, the compose output cut, the Linux harness gap for the ClickHouse workaround rows, native `%fs` unrewritten sites, ClickHouse's ptrace exit and the warm-start swing, as above.
