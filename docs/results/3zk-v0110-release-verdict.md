# 3zk: v0.11.0 release verdict

Verdict: every gate is green on the first attempt; speed 0 FAIL, 60-min stress no hang, no gated check went from pass to fail; at cleanstorm's round 700 the engine stayed stuck in 1 of 9 legs, classed memory so not gated (v0.10.0: 3 of 11), none died; the owner's fxsave healthcheck is slower (87 vs 52 s).

Details: round 700 on this engine, 9 legs (the gate run and two repeats): 1 without a stall, 7 stalled and answered again at the recovery probe with the holder container running, 1 stayed stuck (rewrite, 160553504531: stubs at 3.9 cores, runsc at 0.0, as in v0.10.0's stuck legs; the script stopped the engine). In v0.10.0, 3 of 11 legs stayed stuck there. Rounds 200 and 400 pass with 0 engine deaths. netloop (150 network cycles, the netlink fix) passes in all three modes with the engine's link counts flat.

App check on the owner's PC (rewrite-fxsave, the only fxsave coverage; 2026-12-26, candidate exe from ci 51879243725, repo f314044550; engine log: FP state fxsave, 512 bytes, mask 0x0; sandbox appcontainer): PASS. Times in seconds:
- java 290, postgres ready 223;
- pgbench init / read-write / read-only 16 / 23 / 23;
- postgres after a container restart 53;
- engine restart 12, then postgres ready 29;
- the port before and after both restarts;
- nginx 61, and 5 after a restart;
- healthcheck 87;
- healthcheck burst: settled 58, restart 146, total 171.

Against v0.10.0 on the same PC: healthcheck 52, burst 140, postgres after a container restart 18. **The healthcheck step is slower (87 against 52 s)**, as first seen on main at 1ca2fda (86 s). The owner had asked to treat that as noise unless the release check showed it. It does, so it is listed as an open regression on the owner's fxsave setup, not reproduced in CI (Open, below). The container restart of postgres is also slower (53 against 18 s).

Builds: the gates ran on podman-portable f314044550 (main at the time), pinning gvisor-windows 370605f79f. f314044550 is the candidate e0e6480b9f (= pin-post070, ci 51877319342 green) plus one docs-only commit (`docs/limits.md`, `docs/roadmap.md`, `docs/roadmap/*`). The release commit is f314044550 plus docs-only commits written from these results (`git diff --stat f314044550..` touches only `docs/limits.md`, `docs/roadmap/nodes.yaml`, `docs/roadmap.md` and `docs/roadmap/tracks/*`), so the engine, launcher and workflows are the gated ones. gvisor-windows `windows` was 370605f79f when the speed gate was dispatched and afterwards gained roadmap and results commits only.

**FP mode in CI:** as in 3zi and 3zj, the runners' OS enables XSAVE, so every leg labelled rewrite-fxsave ran xsave (ADR 0056); only the app check covers the fxsave path.

## Known issues (for the release notes and podman-portable docs/limits.md)

- **The engine stalls at about 700 busy execs** (gw:platform-commit-edge-stuck-engine): on a 16 GB machine, about 700 execs whose cleanups fire together (about 1,100 engine processes) usually make the Windows engine stop answering for a while (no answer within 120 s, an answer at the next probe 240 s later), with host commit near its limit, and sometimes it stays stuck. In CI it stalled in 8 of 9 legs, answered again in 7 and stayed stuck in 1 (v0.10.0: 3 of 11 stuck). The commit floor (ADR 0074) prevents the out-of-memory death, with 0 engine deaths in every leg, but the stall's cause is not found. If the engine does not come back, run `podman-portable stop` and start again.
- **Another program that takes the host's commit to the last page still ends the engine** out of memory: the floor protects the engine only against its own guests.
- **A rare exec that never returns** (gw:platform-exec-never-returns-rare): once in 38 acceptance runs of v0.9.0's build, an exec printed its output and never returned while the engine stayed healthy. Not seen in this release's gates; CI snapshots the engine if it happens.
- **API hang after `podman cp`, seen once** (pp:engine-win-api-hang-after-cp): on a build before v0.9.0. Not reproduced since. The API forwards now keep accepting after a failed accept and log the error (d3af8e0b00), so a repeat would leave a trace. Not seen in this release's gates.
- **ClickHouse's self-check** (gw:platform-guest-reads-patched-code): the server exits with code 246 unless ptrace is refused. The workaround in docs/limits.md, a seccomp profile without ptrace, passes in all three Windows modes (hard 51879324849). The Linux hard job still does not stage the profile (ci-linux-clickhouse-noptrace-profile), so the rows fail there as a test gap, as in v0.10.0.
- **Slower than Linux:**
  - .NET start is 2 to 3x slower;
  - ClickHouse's first start patches its 510 MB binary (about 22 s; warm 8 to 12 s);
  - healthcheck probes cost about 160 ms native and 280 to 290 ms in the rewrite modes, against 140 to 170 ms on Linux runsc;
  - the Linux engine's teardown costs about 5 to 7.5x the CPU of stock Podman per operation (owner decision engine-teardown-cost-decision in podman-portable's roadmap).
- **Unrewritten `%fs` sites, narrowed** (ADR 0076): patched program text is closed and tested. Unrewritten code is closed for the standard TLS models and gated by the weekly census, which misses about 2 runs in 540,000. The remainder is non-standard `%fs` use in code that is never patched.
- **Healthcheck slower on the owner's fxsave PC** (pp:engine-win-healthcheck-slower-fxsave; open regression, not reproduced in CI): in the app check the healthcheck step took 87 s against 52 s with v0.10.0, and the postgres container restart 53 s against 18 s.
- **Compose output cut** (workloads-compose-output-cut, parked: compose's die-event race): not seen in these gates.
- **The Windows CPU cap overshoots** over short windows (accepted).

## What is new since v0.10.0

gvisor-windows (de51ae726f..370605f79f):
- **Host commit floor** (ADR 0074, 57e154f1ca). Below 640 MiB plus runsc's heap growth to its next GC, fork, vfork and execve get ENOMEM and guest memory-file extents are refused. A fault waits 10 s, then only its process is killed. The engine no longer dies when its own guests take the host's commit. The commit-failure kill and an extent the host cannot back now reach the engine log (339846f02e).
- **`%fs` proven-closed set** (ADR 0076), plus the census switch and native sampler (ADR 0075; d703409241, 3eadb2e4d0). The tests are TestFSTLSForms and the tlsmat guests built with Debian and Fedora glibc and with musl. The census has a measured miss rate. VEX/EVEX payload 0x64 is no longer taken for an `%fs` site (62cc49ad3c). The stub start refuses memory below 64 KiB.
- **Netlink:** link dumps honour IFLA_MASTER and replies are split into datagrams (00786df52c). `podman network create` no longer fails after about 70 network cycles.
- **API forwards keep accepting after a failed accept** and log accept and dial errors (d3af8e0b00).
- **Tooling, not in the engine:**
  - The merge speed gate judges the runner by its own CPU model's reference (a5fc064ddd).
  - The known-slowdown list is emptied (49885556d8).
  - The vDSO check compares a raw-clock fallback with the host's raw clock (f2e6a795c3, test only).
  - Cleanup (e42c5b1254).

podman-portable (68be9593ca..f314044550):
- New pins of the engine above.
- **netloop** is a gate in the workloads `all` set: 150 cycles, link, address and route counts flat.
- **fs-census** runs weekly over the `all` and `hard` sets and fails with them.
- docs/limits.md:
  - the open defects and a section on what is slower than Linux;
  - v0.11.0 wording for the commit floor and the netlink fix;
  - the `%fs` entry narrowed.
- Cleanup (e0e6480b9f).

## Correctness (CI)

| repo | gate | run | result |
|---|---|---|---|
| podman-portable (e0e6480b9f) | ci, push of the candidate | 51877319342 | pass |
| podman-portable (f314044550, pin 370605f79f) | ci, 3 modes + Linux, version v0.11.0-ci (upgrade test ran) | 51879243725 | pass on attempt 1: 29 jobs, every Windows acceptance leg, limits-linux, upgrade and upgrade-linux |
| | workloads all, 3 modes (includes cleanstorm and netloop) | 51879319121 | pass, 45 jobs; cleanstorm round 700 below |
| | cleanstorm repeats, 3 modes × 2 (exe of 51879243725) | 51928987964, 51929004457 | pass, 6 of 6 jobs; at round 700, 1 leg stayed stuck (not gated; below) |
| | workloads hard (native, rewrite, rewrite-fxsave, stock) | 51879324849 | pass, 79 jobs |
| | workloads hard, Linux engine (exe of 51879243725) | 51928543139 | pass |
| | workloads-agent-workspace (claude, opencode, pi, cline, hermes; 3 modes) | 51879330763 | pass, 29 jobs |
| | isolation-probes | 51879310781 | pass: no new gap |
| gvisor-windows (engine 370605f79f) | ci, build, podman-acceptance-linux, windows-fsscan (push) | 51874164848, 51874164889, 51874164769, 51874164861 | pass |
| | stress, 60 min, native and rewrite, tripwire on and off | 51878675442 | pass: 187, 191, 197 and 187 runs, 0 hangs, 0 engine-start failures |

No red gate, no rerun.

### cleanstorm round 700 and the engine-death check

In the gate run (51879319121) every leg's gated checks passed; the 6 repeat legs passed them too:
- no-wedge, no-livelock and no-starvation in every round;
- **no-engine-death in rounds 200 and 400: 0 engine logs with a panic or fatal error in every leg**;
- engine alive at the end.

At round 700, wedge, starvation and death are reported, not gated; no-livelock is gated in every round but fails only on a stall classed livelock, and a stall with host commit above 95% is classed memory first. Round 700 had 0 engine deaths in every leg.

| leg (job) | burst 700 | worst info, rounds 200 / 400 | round 700 | commit at the stall | recovery |
|---|---|---|---|---|---|
| native (160396702930) | 112 s, 0 failed | 0.33 / 9.13 s | info stopped answering at probe 14 | 34,637 of 35,331 MB | info 0.5 s, exec 0.4 s, holder running (3 processes) |
| rewrite (160396702904) | 199 s, 0 failed | 0.42 / 1.72 s | at probe 8 | 33,316 of 33,626 MB | info 0.96 s, exec 0.49 s, holder running |
| rewrite-fxsave (160396702920) | 147 s, 0 failed | 0.33 / 4.06 s | at probe 11 | 30,969 of 31,921 MB | info 0.78 s, exec 0.55 s, holder running |

At the stall:
- runsc was alive and had used 0.8 to 1.3 cores, the stubs 0.2 to 1.1 cores (851 to 1,100 stub processes);
- there was no out-of-commit failure in runsc's log, and the classification was memory in every leg;
- the commit floor engaged in every leg, per the engine log. In rewrite it refused 6 processes and 54 extents and was back above after 2.6 s (3 crossings). In rewrite-fxsave it killed 2 `podman` cleanup processes after 10 s below the floor and refused 27 processes and 3,304 extents (back above after 20.4 s). In native it killed 3 `podman` cleanup processes. In rewrite, the floor's first crossing (02:26:07) came after info had stopped answering (02:25:29): the stall starts before the floor engages, as docs/limits.md says;
- every gate-run leg answered again at the recovery probe, 240 s after the window.

In these three legs runsc kept running through the stall. In v0.10.0's stuck legs, and in this engine's one stuck repeat leg (below), the stubs held about 4 cores and runsc got almost none. The stall itself is still there and its cause is open (gw:platform-commit-edge-stuck-engine).

Round 700 on this engine (370605f79f), every leg: the gate run (3 legs) and the repeats (6 legs, exe of 51879243725):

| outcome at round 700 | legs | jobs |
|---|---|---|
| no stall (worst info answer 52.1 s) | 1 | 160553538577 (rewrite) |
| stall classed memory, engine answered again at the recovery probe with the holder running | 6 | 160396702930, 160396702904, 160396702920, 160553538509, 160553504503 (info 7.11 s at recovery), 160553504515 |
| stall classed other (commit at 93%, under the memory line), answered again with the holder running | 1 | 160553538517 (rewrite-fxsave) |
| **stuck: info and exec still timed out at the recovery probe; the script took a memdump and stopped the engine** | **1** | **160553504531 (rewrite, repeat 51928987964)** |

The stuck leg:
- Classed memory+livelock-cpu, with commit at 30,843 of 31,757 MB at the stall.
- Stubs took 3.85 cores and runsc 0.01, with runsc's threads Ready. Every process was at BelowNormal priority. That is STARVED, the picture of v0.10.0's three stuck legs.
- 10 hot stub threads, each about 4 s of user CPU in 10 s. None was polling an odd vDSO count.
- 11 minutes later it was the same: stubs 3.97 cores, runsc 0.00.
- The commit floor crossed only once, at 10:19 during the memdump, so the floor had not engaged before the stall.
- **Why it did not fail a gate:** its CPU picture is a livelock (stubs over 3 cores, runsc under 0.5), the same as v0.10.0's gated red. But host commit was at 97% (30,843 of 31,757 MB), above the script's 95% memory line, so the stall was classed memory (`memory+livelock-cpu`). no-livelock fails only on a livelock class, and the wedge is reported, not gated, at round 700. v0.10.0's red leg differed only in sitting 165 MB under that line. The leg's other checks passed; engine-alive-at-end passed after the stop.
- The stacks file (stacks-700.stacks.txt) is in the job's artifact.

- **Commit floor:** per the engine log it engaged in 6 of the 7 legs that stalled and answered again (not in 160553504515), with 0 to 3 kills of podman cleanup processes each; the leg without a stall had 23 kills.
- **Rounds 200 and 400:** they passed in all 9 legs with 0 engine deaths.
- **Against v0.10.0:** 1 of 9 stuck against 3 of 11; with legs this few the difference is not significant.

### Row by row against v0.10.0

Every check of every workload job, by mode, compared with the v0.10.0 gate runs (51232176506, 51232182376, 51241810968, 51232188354, 51232171147), at check level, ungated (info) checks included:
- **No gated check went from pass to fail, and no gated check was dropped.**
  - workloads all: 396 checks to 405.
  - hard: 340 to 348.
  - hard Linux: 84 to 86.
  - agent-workspace: 135 checks, identical.
- **Fixed:** cleanstorm rewrite no-livelock, v0.10.0's red leg, is PASS.
- **New checks:**
  - netloop: 12, all pass.
  - the fedora workload's rows: engine-alive-at-end pass, fedora-tools info pass, in each hard leg and Linux.
- **CPU feature rows moved with the runner, not the engine.**
  - The AVX-512 vecstate and binary-v512 rows ran in rewrite and rewrite-fxsave this time; in v0.10.0 they ran in native and rewrite.
  - Skip reason, native leg this time and rewrite-fxsave then: `not exercised: the host CPU lacks the feature (exit 132)`. Each mode's job lands on its own runner.
  - Every row that ran passed.
- **Ungated sqlite concurrency rows varied as before:**
  - native: autocommit-share and two-writers went from info-FAIL to info-PASS;
  - rewrite-fxsave: two-writers went from info-PASS to info-FAIL.
- **Isolation table:** identical to v0.10.0 row by row except the info row `info.fw.rules-count`. It reads 198 / 55 / 55 / 55 / 55 / 217 (linux-podman, linux-engine, the three Windows modes, podman 5.7) against 198 / 124 / 124 / 124 / 124 / 217. Not gated. In v0.10.0 the probe's nft dump still held chains for six probe networks (`nv_*_10_89_0_0` to `10_89_5_0`) next to the default network's. This time it holds only the default network's chain. So netavark now removes a network's rules with the network. That fits the netlink fix (IFLA_MASTER: netavark removes empty bridges again), which netloop's flat counts show from the link side.

## Speed (CI)

windows-profile 51878675442, gate=release: appspeed and pgstart, median of 3, raw factor against gVisor on Linux (runsc systrap) of the same run, `tools/windows/bench/stage2-check.py`.
- Result: **0 FAIL**.
- Runner check: the CPU loop of native over Linux runsc is 1.00x (VOID above 1.5x).

| measure | native | rewrite | rewrite-fxsave (xsave) | limit | v0.10.0 (3zj) |
|---|---|---|---|---|---|
| pgbench -S, % of runsc | 126% | 110% | 107% | >= 50% native, >= 33% rewrite modes | 154 / 135 / 149% |
| TPC-B synchronous_commit=off, % of runsc | 91% | 80% | 80% | same | 151 / 134 / 141% |
| one container fsync / Windows flush | 1.03x | 1.04x | 1.07x | <= 2x | 0.96 / 0.96 / 1.05x |
| one container fdatasync / Windows flush | 0.51x | 0.53x | 0.52x | <= 2x | 0.48 / 0.54 / 0.53x |
| java -version, x runsc | 5.62x | 4.88x | 5.00x | <= 10x | 2.57 / 3.14 / 3.71x |
| javac (Check.java / test program), x runsc | 2.21x / 2.05x | 2.07x / 2.08x | 2.07x / 2.03x | <= 10x | 1.37/1.36, 1.33/1.41, 1.27/1.34x |
| jshell, x runsc | 2.26x | 1.96x | 2.01x | <= 10x | 1.32 / 1.37 / 1.30x |
| test programs (threads / LongStream), x runsc | 3.50x / 4.95x | 3.30x / 2.76x | 3.13x / 2.89x | <= 10x | 1.11/3.24, 1.09/1.91, 1.00/3.38x |
| postgres time-to-ready, steady, x runsc | 2.09x | 2.07x | 2.22x | <= 3x | 1.71 / 1.86 / 1.78x |
| postgres first start after the pull (reported) | 2.66x | 3.48x | 2.47x | not gated | 2.98 / 3.62 / 2.15x |

pgstart (same run), container start to pg_isready, median of 14 (not a gated row):

| | native | rewrite | rewrite-fxsave | Linux runsc |
|---|---|---|---|---|
| this release | 5.33 s (1.93x) | 5.63 s (2.03x) | 5.67 s (2.05x) | 2.77 s |
| v0.10.0 | 5.87 s (3.43x) | 6.38 s (3.73x) | 6.52 s (3.81x) | 1.71 s |

**Every ratio against runsc got worse except the flush rows, pgstart and the first start. The runners changed again; the same-runner merge gate shows the engine did not slow down.**
- **Runners:** the Windows runner moved from AMD EPYC 9V45 to Intel Xeon Platinum 8573C; Linux runsc ran on an AMD EPYC 9V74.
- **Linux runsc in this run:**
  - pgbench -S 12,996 tps, against 19,741 in v0.10.0's run;
  - java -version 0.08 s, against about 0.07 s.
- **Control:** the fixed v0.3.0 binary in the same run moved in the same direction.

| | v0.3.0 control | native |
|---|---|---|
| pgbench -S | -44% (31,664 to 17,783 tps) | -46% (30,321 to 16,419 tps) |
| TPC-B off | -51% (4,120 to 2,038 tps) | -54% (4,134 to 1,914 tps) |
| java -version | not a control: 73.7 s, the v0.3.0 leg is broken for Java | 2.5x slower (0.18 to 0.45 s) |

For java -version there is no control in this run. The same engine code ran it in 0.23 s on an AMD EPYC 9V74 runner (merge gate below) and in 0.45 s on this Xeon 8573C runner, while their CPU loops were almost equal. That is an effect of the runner model that the CPU loop does not capture.
- **Same-runner check:** the merge speed gate (ADR 0052) compares each engine merge with v0.10.0's engine (baseline de51ae726f) on one runner. It found java -version at 0.23 s against 0.23 s native and 0.32 against 0.28 s rewrite (bound 1.45x), at the last merge before the candidate: cleanup-v0110, windows-profile 51864756279, 0 FAIL.
- **Earlier engine merges since v0.10.0** also had 0 FAIL in their merge gates: commit floor 51784578609, fs-poison 51505179151, fs-canary 51425498250.
- So the engine's own speed against v0.10.0 is unchanged within the merge gate's bounds. The raw ratios here describe this pair of runners.

## Open

- **The round-700 stall** at the host-commit edge (known issue above, gw:platform-commit-edge-stuck-engine): the cause is open. The floor removes the death; the engine still stayed stuck in 1 of 9 legs, starved by stubs at about 4 cores.
- **Still open from v0.10.0:** the rare exec that never returns, the API hang after cp, ClickHouse's self-check and the Linux harness gap for its workaround rows, the compose output cut, and the slowdowns against Linux.
- **Healthcheck slower on the owner's PC (fxsave)**: the app check's healthcheck step took 87 s against 52 s with v0.10.0 on the same PC (first seen at main 1ca2fda, 86 s), and the postgres container restart 53 s against 18 s. In CI no healthcheck check changed result against v0.10.0, and these gates do not time healthchecks against v0.10.0, so the regression is not reproduced in CI. The cause is open. 1ca2fda moved the pin from ae76373757 to d703409241, which adds fs-canary and fs-poison (the %fs exposure counters and native sampler). Whether a build on ae76373757 was checked on that PC is not recorded here, so the range is a lead, not a finding.
