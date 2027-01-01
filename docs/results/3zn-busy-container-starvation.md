# 3zn: A busy container starved the engine because Go turns off Windows' priority boost

Verdict: Go turns off Windows' dynamic priority boost for runsc (`SetProcessPriorityBoost`), while the stubs keep it, so busy guest threads outrank the Sentry's woken threads and the engine gets almost no CPU. A stub thread that has run guest code for more than 100 ms without coming back to the Sentry is now lowered two levels and restored when it next returns. Starting container B next to a busy container takes 0.60 to 0.82 s (1.2 to 1.9x idle), against 19.5 to 79 s before.

Node `platform-busy-guest-engine-share`; ADR 0088. Branches `busystart-gate` (the gate), `busystart-diag` (the arms), `starve-demote` to `starve-demote-3` (the change and its two rebuilds), `starve-final` and `starve-final-merge` (merged with windows). podman-portable `starve-demote-gates`.

## Evidence for the cause

Setup: container A runs 8 busy loops with no CPU flags on a 4-CPU runner (EPYC 7763, all processes BelowNormal, Win32PrioritySeparation 0x2, runsc PriorityBoostEnabled False). Container B then starts.

Gate, red first (52742550963, windows eecba1ec3; limit is max(2x idle median, 1 s)): native 24.7 s against 1.37 s, rewrite 66 s, rewrite-fxsave 72 s and a timeout. Idle starts are 0.48 to 1.25 s. v0.11.1 is the same (19 to 27 s, 55 to 95 s); v0.11.0 did not answer within an hour in rewrite. `run --rm` and `exec` are 20 to 120x slower.

Thread sampler (diagnosis 52742955799, a High-priority sampler every 250 ms during B's start): runsc has about 5 threads Ready at priority 6 and runs 0.00 to 0.03 cores. A's threads hold the CPUs, Ready at 6 in rewrite and at 7 to 8 in native (the stubs keep Windows' boost). Nobody waits for a lock: runsc is Ready and not running.

Arms (52742955799, one runner, 2 rounds each, B's start in s):

| arm | native | rewrite |
|---|---|---|
| base | 20.4, 23.9 | 57.6, 57.4 |
| A in a CPU job (`--cpus 4`, 100 ms debugger polls) | 21.4, 20.5 | 80.8, 81.9 |
| A capped at 3 of 4 CPUs | 18.1, 22.6 | 61.5, 61.6 |
| A or B with `--cpu-shares` | 17.5 to 23.7 | 55.6 to 84.9 |
| runsc one class up (ADR 0070's direction) | 55.0, 53.3 | 3.5, 4.4 |
| A's busy processes one class down (base 6 to 4) | 0.71, 0.75 | 0.60, 0.56 |
| A's busy processes kept off one CPU | 0.74, 0.70 | 0.70, 0.88 |

Raising runsc fails in native mode: B's own stubs (podman, conmon) queue behind A's at equal priority. Re-enabling the boost for runsc is too weak (below). A reserved CPU works but takes a CPU from every busy container.

## A/B of the change

Boost-only against IDLE against two levels, B's start:

| variant | native | rewrite | run |
|---|---|---|---|
| change off | 21.9 to 27 s | 56 to 75 s | 52794827108 |
| runsc's boost re-enabled | 11.1 to 12.5 s | 8.0 to 8.2 s | 52794827108 |
| two levels down (`LOWEST`), first build 080bc490e | 0.95 to 0.99 s | 0.84 to 1.54 s | 52794827108 |
| IDLE (-15), 5 rounds | median 1.42, 1.52 s | median 0.85 s | 52978446698 |
| two levels down, 5 rounds | median 1.21 s (0.79 to 6.8) | median 0.84 s | 52978446698 |

IDLE did not start B faster. In native mode it also broke CPU weights: oom `cpu-shares-all` measured A/B 0.95 against the 0.35 to 0.65 wanted, with the stubs using about 2 of 4 CPUs (podman-portable 52978450916); two levels is green (52794860657, 53010195098). The sampler on IDLE in native showed runsc running about 0.75 cores and Ready about 0.2: busy with lost-%fs repairs of preempted spinners, not starved.

## Gate runs

Final build 504d46708, busystart gate 53010185420 (busy median <= max(2x idle, 1 s)):

| mode | idle median | busy median | ratio | before |
|---|---|---|---|---|
| native | 0.43 s | 0.77 s | 1.8x | 19.5 to 26.0 s |
| native, second session | 0.44 s | 0.82 s | 1.9x | |
| rewrite | 0.48 s | 0.72 s | 1.5x | 53.8 to 66 s |
| rewrite-fxsave | 0.50 s | 0.60 s | 1.2x | 71.6 s, then timeout |

`run --rm`: native 1.7x, rewrites 0.95 to 1.0x of idle. `exec`: native 1.4x, rewrites 1.0x. Native over 5 rounds (prof-native sessions of 53010587876): 0.83 to 1.06 s, 21.9 to 25.0 s with the change off.

## Fairness, pgbench, lockhold (53010587876)

pgbench -S -c 4, 30 s, next to A's 8 loops:

| mode | alone | with A, change on | with A, today | A's CPU while pgbench runs, on |
|---|---|---|---|---|
| native | 17.1k, 20.4k tps | 6.3k, 11.4k tps | 75, 112 tps | 1.6, 1.5 cores |
| rewrite | 12.5k, 16.4k tps | 16.0k, 10.0k tps | 6.5, 10.9 tps | 0.44, 0.53 cores |

A keeps 0.4 to 1.6 cores; today pgbench runs at 0.05 to 0.7% of its alone rate. Two busy containers (8 loops each, min/max CPU share over 30 s): native 0.73 on, 0.73 off; rewrite 0.71 on, 0.50 off.

Lockhold (a holder computes 150 ms inside a mutex, a waiter takes it every 5 ms):

| case | holder's section p50 / max | waiter's wait p90 / max |
|---|---|---|
| alone | 146 to 153 / 150 to 159 ms | 145 to 151 / 147 to 158 ms |
| next to busy A, on | native 158 / 173, rewrite 145 / 148 ms | native 154 / 162, rewrite 143 / 146 ms |
| next to busy A, today | native 275 / 756, rewrite 408 / 597 ms | native 498 / 792, rewrite 801 / 915 ms |
| busy A + pgbench, on | native 172 / 324, rewrite 158 / 202 ms | native 188 / 432, rewrite 159 / 183 ms |
| busy A + pgbench, today | native 251 / 627, rewrite 389 / 713 ms | native 413 / 821, rewrite 835 / 1,094 ms |

No priority inversion: the lowered holder still runs ahead of the other lowered spinners and its waiter sleeps. The first fairness run (52979117032) had an invalid two-container split and lockhold (hot-set detection; bind mount not shared) and was redone with a fixed harness.

## Native %fs repair counts

In native mode a preempted busy thread loses its %fs base and the Sentry repairs it through the debugger. Over the 5 busy rounds (GVISOR_PROFSTATS, 53010587876): 91,590 repairs at 0.8 ms each with the change, 59,457 at 13 ms each without. With the change the Sentry spends about one CPU on them; that is why native stays at 1.8 to 1.9x idle against 1.2 to 1.5x in rewrite.

## Merge gates and the rest

- Merge speed gate 53010190098: 0 FAIL; pgbench -S at 0.97x (native) and 0.95x (rewrite) of v0.11.0's engine. Earlier builds: 52794820534, 52978442244.
- idlefork (52794808058, 52978432236): slowest call 30 to 33 ms (limit 300); with 4 spinners about 1.8 million calls/s, the rate without spinners (3zl: tens of thousands).
- podman-portable oom and cleanstorm: green on build 1 (52794860657) and build 3 (53010195098); red on the IDLE build (52978450916, cpu-shares-all native).
- ci 52978432236: green, with TestDemote. The first build's only red was gofmt.
- The prof-native-off job of 53010587876 was red only on the gate step (it measures the change off).

## Open

- Native %fs repair cost under preemption: node `platform-native-fs-repair-under-preemption`.
- Hotfix v0.11.2 is being built from `hotfix-v0111` (the demote commits plus the busystart gate).
