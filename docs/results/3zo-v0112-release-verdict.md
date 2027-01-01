# 3zo: v0.11.2 release verdict

Verdict: every gate green except one rare Firefox crash in rewrite (12 of 12 repeats pass on v0.11.2 and v0.11.1); a busy container no longer starves the engine (start next to one 0.41 to 0.60 s, was 19 to 95 s); speed 0 FAIL, 60-min stress no hang.

Details:
- **The fix:** v0.11.2 is v0.11.1 plus ADR 0088 (results 3zn). A guest thread that runs for 100 ms without coming back to the Sentry is lowered two priority levels.
- **The busystart gate:** a container next to one running 8 busy loops with no CPU flags now starts within 1.05x to 1.73x of idle. Medians: 0.41 to 0.60 s busy against 0.33 to 0.39 s idle. On v0.11.1 it took 19 to 27 s native and 55 to 95 s in the rewrite modes.
- **Against v0.11.1:** no gated check went from pass to fail, except one Firefox crash in rewrite mode in the hard gate, which is red.
  - Its A/B repeats pass in 12 of 12 legs, on v0.11.2 and on v0.11.1 alike.
  - It is classed a rare crash of unknown cause, not shown to come from this change (below).

App check on the owner's PC (rewrite-fxsave, the only fxsave coverage; 2027-01-01, candidate exe from ci 53079187395; sandbox appcontainer): APP PASS, no Defender detection. Times:

| step | time |
|---|---|
| java | 234 s |
| postgres ready | 201 s |
| pgbench init / read-write / read-only | 12 / 22 / 21 s |
| postgres container restart | 10 s |
| engine restart, then postgres | 7 s, then 15 s |
| nginx | 38 s |
| healthcheck | 29 s |
| healthcheck burst | 99 s (v0.11.1: 114 s) |

Engine idle: 162 to 164 MB private.

**The java step rose from 171 s (v0.11.1's check) to 234 s.** No cause is claimed. This PC's java step has swung widely on earlier releases too: 281 s on v0.10.0, 290 s on v0.11.0, 319 s on v0.11.1's first candidate and 171 s on its release build. The step includes the first pull, the PC is often short of memory, and earlier focused loops there showed a large spread. java -version in CI is in the speed section below.

Builds: the gates ran on podman-portable `release-v0112` 6194450cbc, pinning gvisor-windows hotfix-v0112 6d4646cdafb5b91aae3046058cdb7a959ce55778. That engine is v0.11.1's a09466bac9 plus:
- ADR 0088's demotion (bc828cc339);
- the busystart gate routing (workflow only).

A docs-only commit on top (c1d938d, `docs/limits.md`) adds the privileged network-sysctl known issue. The speed gate ran on `gate-v0112-speed`, a branch at the same SHA. A second dispatch on hotfix-v0112 cancels a running windows-profile on that ref (its concurrency group), as happened to 53079090459.

**FP mode in CI:** the runners' OS enables XSAVE, so every leg labelled rewrite-fxsave ran xsave; only the app check covers fxsave.

## What is fixed in v0.11.2

- **A busy container no longer starves the engine** (pp:engine-win-busy-container-starves-engine, gw:platform-busy-guest-engine-share; ADR 0088, results 3zn).
  - A stub thread that runs guest code for 100 ms without a system call, fault or signal drops from base 6 to 4 in CI's BelowNormal class, and from 8 to 6 in Normal. It gets its priority back at its next return to the Sentry.
  - The engine's woken threads no longer queue behind spinning guest threads. Go turns off Windows' wake boost for runsc, so before this they did.

## What behaves differently (ADR 0088's fairness change)

- A compute-bound thread runs on the CPU that interactive threads leave, like Linux's CFS favouring sleepers, but stricter.
- On a saturated host a CPU-bound container gets less than an even share: 0.4 to 1.6 of 4 cores next to a busy pgbench. Before, pgbench ran at 0.05 to 0.7% of its alone rate.
- Nothing starves outright: Windows' balance-set manager still runs any thread that has been Ready for about 4 s.
- Unchanged: two busy containers still share alike, a lone busy container still gets every idle CPU, and `--cpus` / `--cpu-shares` apply as before.
- Knobs: `WINSTUB_DEMOTE_MS` (100; 0 turns it off) and `WINSTUB_DEMOTE_PRIO` (-2).

## Known issues

- **A `--privileged` container can change some of the engine's own network settings** (`/proc/sys/net`, for example `ip_forward`). Writing `ip_forward=0`, as Android's netd does, breaks the published ports of all containers until the engine is restarted. Workaround: restart the engine, and avoid privileged containers that change network sysctls. Fixed in the next release.
- **Firefox crashed once in rewrite mode** (pp:engine-win-firefox-rewrite-segv-rare, below): rare, cause unknown.
- **Native mode's %fs repairs under preemption** cost about one Sentry CPU while busy threads run (ADR 0088, follow-up platform-native-fs-repair-under-preemption).
- **Round 1,400 at the host-commit edge**, another program taking the last commit, the rare exec hang, the API hang after cp, ClickHouse's self-check and its Linux test gap, the slowdowns against Linux, unrewritten `%fs`, the compose output cut: as in 3zm.

## Correctness (CI)

| repo | gate | run | result |
|---|---|---|---|
| gvisor-windows (hotfix-v0112 6d4646cdaf) | ci, merge speed gate against a09466bac9, busystart (red-first on v0.11.1's engine: 53067099619 failed), podman-portable oom and cleanstorm (the hotfix's own gates) | 53066019075, 53066035032, 53067102845, 53066103701 | pass |
| | busystart in the release set | 53079099326 | pass (table below) |
| | release speed gate and stress, 60 min, native and rewrite, tripwire on and off | 53079160646 | pass: 0 FAIL; 203, 191, 203 and 206 runs, 0 hangs, 0 engine-start failures |
| podman-portable (6194450, pin 6d4646cdaf) | ci, 3 modes + Linux, version v0.11.2-ci | 53079187395 | pass |
| | workloads all, 3 modes | 53079192798 | pass, 45 jobs |
| | workloads hard (native, rewrite, rewrite-fxsave, stock) | 53079195472 | **red: firefox (rewrite)**, 78 of 79 jobs pass |
| | Firefox A/B repeats, 3 modes each | 53086209116, 53086223891 (v0.11.2 exe); 53086216411, 53086231392 (v0.11.1 exe, ci 52585339330) | pass, 12 of 12 legs |
| | workloads hard, Linux engine (exe of 53079187395) | 53085586422 | pass, 20 jobs |
| | workloads-agent-workspace | 53079201346 | pass, 29 jobs |
| | isolation-probes | 53079190079 | pass |

### busystart

Release set 53079099326: container A has 8 busy loops and no CPU flags; 3 rounds each. The gate is the busy median at most max(2x idle median, 1 s).

| mode | idle median, start B | busy median, start B | ratio | `run --rm` busy / idle | `exec` busy / idle | verdict | v0.11.1 (3zm), busy start B |
|---|---|---|---|---|---|---|---|
| native | 0.345 s | 0.597 s | 1.73x | 1.83x | 1.55x | PASS | 18.9 to 27.2 s |
| rewrite | 0.386 s | 0.406 s | 1.05x | 1.05x | 1.07x | PASS | 55.9 to 82.0 s |
| rewrite-fxsave | 0.329 s | 0.492 s | 1.50x | 1.24x | 1.17x | PASS | 54.9 to 94.8 s |

Containers in a CPU job, from oom's `cpu-shares-*-start` rows in workloads all: container B started in 0.35 to 0.77 s next to A's 8 busy processes (limit 5 s).

### The red leg: Firefox, rewrite

Job 164368825738 of hard 53079195472:
- `firefox-screenshot` failed: Firefox as root exited 139 (segfault). The pwuser retry then timed out (rc 124) without a PNG, and the container took 105.1 s.
- `firefox-js-pixel` failed: no pixel line.
- native (11.4 s), rewrite-fxsave (12.7 s) and stock passed in the same run.
- The engine log has no panic or fault line, and the artifact has no core dump.

The repeats, Firefox only, 3 modes each:
- v0.11.2 exe: 53086209116, 53086223891.
- v0.11.1 exe: 53086216411, 53086231392.
- All 12 legs passed, Firefox as root exiting 0: rewrite 13.9 to 17.4 s, rewrite-fxsave 13.0 to 15.5 s, native 9.8 to 13.2 s.

How much that settles:
- Only 2 legs per engine were plain rewrite, so a rare crash on either engine is not excluded.
- Of the 10 Windows Firefox legs in the last 60 workloads runs, this is the only failure, and no earlier flake is recorded.

Classed a rare crash of unknown cause, not shown to come from ADR 0088. It is reported as a red gate; node pp:engine-win-firefox-rewrite-segv-rare carries it.

### Row by row against v0.11.1

Every check of every job by mode, ungated (info) checks included, against v0.11.1's gate runs (52585358322, 52585364143, 52624496468, 52585370095, 52585351029):
- **workloads all:** 417 checks, no gated change. Three ungated sqlite concurrency rows went from info-PASS to info-FAIL (autocommit-share rewrite, two-writers native and rewrite). These rows vary between runs, as in 3zj and 3zm.
- **hard:** 348 checks. The only changes are the two Firefox rewrite rows above.
- **hard Linux:** 86 checks, identical.
- **agent-workspace:** 135 checks, identical.
- **isolation table:** identical row by row.

cleanstorm, no stall in any round of any leg:

| leg | worst info answer, rounds 200 / 400 / 700 / 1,400 |
|---|---|
| native | 0.27 / 0.30 / 0.40 / 1.59 s |
| rewrite | 0.29 / 0.60 / 0.38 / 2.28 s |
| rewrite-fxsave | 0.38 / 0.55 / 0.53 / 1.64 s |

netloop: 150 of 150 cycles, counts flat, in all three modes.

## Speed (CI)

windows-profile 53079160646 (branch gate-v0112-speed = 6d4646cdaf), gate=release, median of 3, raw factor against Linux runsc in the same run.
- Result: **0 FAIL**.
- Runner check: 0.78x. Windows ran on an AMD EPYC 9V74, Linux on an EPYC 7763.

| measure | native | rewrite | rewrite-fxsave (xsave) | limit | v0.11.1 (3zm) |
|---|---|---|---|---|---|
| pgbench -S, % of runsc | 237% | 187% | 190% | >= 50% / 33% | 118 / 110 / 105% |
| TPC-B synchronous_commit=off, % of runsc | 173% | 143% | 145% | same | 109 / 101 / 98% |
| one container fsync / Windows flush | 1.80x | 1.15x | 1.81x | <= 2x | 0.98 / 0.99 / 1.00x |
| one container fdatasync / Windows flush | 0.87x | 0.51x | 1.20x | <= 2x | 0.52 / 0.50 / 0.50x |
| java -version, x runsc | 2.30x | 2.90x | 2.80x | <= 10x | 2.71 / 3.29 / 3.71x |
| javac (Check.java / test program), x runsc | 1.31 / 1.25x | 1.22 / 1.21x | 1.21 / 1.20x | <= 10x | 1.80/1.77, 1.58/1.64, 1.78/1.91x |
| jshell, x runsc | 1.26x | 1.21x | 1.25x | <= 10x | 1.65 / 1.82 / 1.76x |
| test programs (threads / LongStream), x runsc | 1.63 / 2.65x | 1.55 / 2.08x | 1.37 / 2.19x | <= 10x | 1.76/3.97, 1.58/2.59, 1.73/2.59x |
| postgres time-to-ready, steady, x runsc | 1.51x | 1.71x | 1.64x | <= 3x | 1.71 / 1.85 / 1.93x |
| postgres first start after the pull (reported) | 2.28x | 2.28x | 2.45x | not gated | 3.37 / 3.71 / 3.49x |

**Stress, 60 min** (native and rewrite, tripwire on and off): 203, 191, 203 and 206 runs, 0 hangs, 0 engine-start failures. v0.11.1: 197 to 210 runs, 0 hangs.

**pgstart** (same run, median of 14): 6.42 / 6.98 / 6.86 s against 1.81 s for Linux runsc (3.55 / 3.86 / 3.79x). v0.11.1: 6.42 / 6.89 / 6.71 s against 1.69 s. Not gated.

**The rates rose against runsc because Linux runsc was slow on this runner pair** (EPYC 7763), not because Windows got faster.
- Linux runsc: pgbench -S 8,428 tps and TPC-B off 1,421 tps in this run.
- Windows native: 19,948 and 2,465 tps, close to v0.11.1's gate.
- The Windows-only flush ratios moved with the Windows runner: fsync 1.15 to 1.81x, under the 2x limit.

**Same-runner check:** the hotfix's merge speed gate 53066035032 compares 6d4646cdaf with v0.11.1's engine a09466bac9 on one runner and has 0 FAIL.

| measure | native | rewrite |
|---|---|---|
| pgbench -S | 1.013x | 0.990x |
| TPC-B off | 1.009x | 1.011x |
| postgres steady | 0.968x | 1.075x |
| java -version | 1.043x | 0.893x |

So the engine's speed is unchanged against v0.11.1 within the gate's bounds.

## Open

- The Firefox rewrite crash (pp:engine-win-firefox-rewrite-segv-rare): repeat with a core dump or GVISOR_PROFSTATS.
- Native mode's %fs repair cost under preemption (platform-native-fs-repair-under-preemption).
- The privileged network-sysctl issue, fixed in the next release.
