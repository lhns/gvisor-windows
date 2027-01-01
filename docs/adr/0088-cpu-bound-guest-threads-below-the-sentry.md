# 0088. CPU-bound guest threads run below the Sentry and interactive guests

- Status: Accepted (owner, 2027-01-01)
- Date: 2027-01-01

## Context
- **A busy container starves the engine.** Container A runs 8 busy loops with no CPU flags on a 4-CPU runner. Starting container B then takes 19.5 to 26.0 s in native mode and 53.8 to 78.9 s in the rewrite modes, against 0.48 to 1.25 s idle (gate run 52742550963, windows eecba1ec3). v0.11.1 is the same (3zm: 19 to 27 s and 55 to 95 s); v0.11.0 did not answer within an hour in rewrite. `podman run --rm` and `exec` are 20 to 120x slower.
- **The Sentry's woken threads never get Windows' wake boost.** The Go runtime turns dynamic priority boosting off for its own process (`runtime/os_windows.go`, `SetProcessPriorityBoost(currentProcess, 1)`; runsc reports PriorityBoostEnabled False). The stubs are not Go programs and keep the boost. So runsc's woken threads queue at their base priority behind the guest threads that spin, and in native mode the spinners themselves run boosted.
  - Thread sampler (diagnosis 52742955799, samples every 250 ms while B starts): runsc has about 5 threads Ready at priority 6 and 0.00 to 0.03 running for the whole start. A's threads hold the CPUs, Ready at 6 in rewrite and at 7 to 8 in native.
- **What moved B's start** (52742955799, one runner, 2 rounds each, B's start in s):

| arm | native | rewrite |
|---|---|---|
| base | 20.4, 23.9 | 57.6, 57.4 |
| A in a CPU job (`--cpus 4`, 100 ms debugger polls) | 21.4, 20.5 | 80.8, 81.9 |
| A capped at 3 of 4 CPUs | 18.1, 22.6 | 61.5, 61.6 |
| A or B with `--cpu-shares` | 17.5 to 23.7 | 55.6 to 84.9 |
| runsc one class up (ADR 0070's direction) | 55.0, 53.3 | 3.5, 4.4 |
| A's busy processes one class down (base 6 to 4) | **0.71, 0.75** | **0.60, 0.56** |
| A's busy processes kept off one CPU | 0.74, 0.70 | 0.70, 0.88 |

- Raising runsc fails in native mode: B's own stubs (podman, conmon) then queue behind A's at equal priority. ADR 0070 proposed the same raise and was dropped for a 1.2 to 1.5x cost on pgbench (superseded by 0071).
- Re-enabling Windows' boost for runsc is a one-line change but too weak: B's start becomes 11.1 to 12.5 s native and 8.0 to 8.2 s rewrite (A/B 52794827108).
- A reserved CPU works but takes a CPU from every busy container.

## Decision
- A stub thread that has run guest code for 100 ms without coming back to the Sentry is lowered two priority levels (`THREAD_PRIORITY_LOWEST`, base 6 to 4 in CI's BelowNormal class, 8 to 6 in Normal). It gets its priority back as soon as it next comes back: a system call, a fault, a signal. The Sentry never resumes a lowered thread.
- One platform-wide goroutine checks the guest threads that are out, every 50 ms, and runs only while there are any. There is no per-stub timer (results 3zl). Registration happens only where the Sentry already blocks in a host wait, never on the spin path.
- Knobs: `WINSTUB_DEMOTE_MS` (100; 0 is off) and `WINSTUB_DEMOTE_PRIO` (-2).
- **Why not lower further:** `THREAD_PRIORITY_IDLE` (-15) did not start B faster: native median 1.42 and 1.52 s against 1.21 s at -2, rewrite 0.85 against 0.84 s (A/B 52978446698, 5 rounds). In native mode it also broke CPU weights. oom cpu-shares-all measured A/B 0.95 against the 0.35 to 0.65 wanted, with the stubs using only about 2 of 4 CPUs (podman-portable 52978450916; green at -2 in 52794860657 and 53010195098). Idle-priority threads are preempted by every wake-up, and each preemption costs a lost-%fs-base repair in the Sentry.

## Consequences
Numbers are on build 504d46708 (windows 1a6d81b61 + this change) unless noted.

**B's start next to a busy container** (busystart gate 53010185420; the gate is busy median <= max(2x idle median, 1 s)):

| mode | idle median | busy median | ratio | before |
|---|---|---|---|---|
| native | 0.43 s | 0.77 s | 1.8x | 19.5 to 26.0 s |
| native, second session | 0.44 s | 0.82 s | 1.9x | |
| rewrite | 0.48 s | 0.72 s | 1.5x | 53.8 to 66 s |
| rewrite-fxsave | 0.50 s | 0.60 s | 1.2x | 71.6 s, then timeout |

- `run --rm`: native 1.7x, rewrites 0.95 to 1.0x of idle.
- `exec`: native 1.4x, rewrites 1.0x of idle.
- Native, 5 rounds (the prof-native sessions of 53010587876): 0.83 to 1.06 s; with the change off, 21.9 to 25.0 s.

**Native's remaining cost.** In native mode the busy threads lose their %fs base each time they are switched out, and the Sentry repairs it through the debugger.
- During the 5 busy rounds: 91,590 repairs at 0.8 ms each with the change, against 59,457 at 13 ms each without (53010587876, GVISOR_PROFSTATS). About one CPU of the Sentry goes to these repairs.
- This is a native-mode cost, follow-up `platform-native-fs-repair-under-preemption`; it does not block this ADR.

**Interactive work next to a busy container** (pgbench -S -c 4, 30 s, next to A's 8 loops; 53010587876):

| mode | pgbench alone | with A, change on | with A, today | A's CPU while pgbench runs, change on |
|---|---|---|---|---|
| native | 17.1k, 20.4k tps | 6.3k, 11.4k tps | 75, 112 tps | 1.6, 1.5 cores |
| rewrite | 12.5k, 16.4k tps | 16.0k, 10.0k tps | 6.5, 10.9 tps | 0.44, 0.53 cores |

- The busy container is not starved: it keeps 0.4 to 1.6 cores while pgbench saturates the CPUs.
- Today it is pgbench that starves, at 0.05 to 0.7% of its alone rate.

**Two busy containers keep sharing** (8 loops each, CPU of each container's processes over 30 s; min/max): native 0.73 on, 0.73 off; rewrite 0.71 on, 0.50 off. Both containers are lowered alike, so the split is unchanged.

**A guest lock held across a lowering** (lockhold: a holder computes 150 ms inside a mutex, a waiter takes it every 5 ms; same container; 53010587876):

| case | holder's section p50 / max | waiter's wait p90 / max |
|---|---|---|
| alone | 146 to 153 / 150 to 159 ms | 145 to 151 / 147 to 158 ms |
| next to busy A, change on | native 158 / 173, rewrite 145 / 148 ms | native 154 / 162, rewrite 143 / 146 ms |
| next to busy A, today | native 275 / 756, rewrite 408 / 597 ms | native 498 / 792, rewrite 801 / 915 ms |
| busy A + pgbench, change on | native 172 / 324, rewrite 158 / 202 ms | native 188 / 432, rewrite 159 / 183 ms |
| busy A + pgbench, today | native 251 / 627, rewrite 389 / 713 ms | native 413 / 821, rewrite 835 / 1,094 ms |

- No inversion appeared: the lowered holder still runs ahead of the other lowered spinners, and its waiter sleeps.
- A holder in one container can be delayed by interactive load in another. That is the general fairness change below.

**Speed and the other gates:**
- Merge speed gate 53010190098: 0 FAIL. pgbench -S at 0.97x / 0.95x of v0.11.0's engine in native / rewrite, and every gated row within its bound. The first build passed too: 52794820534 and 52978442244.
- idlefork (ci 52794808058, 52978432236): slowest call 30 to 33 ms (limit 300). With 4 spinners the busy process makes about 1.8 million calls/s, its rate without spinners (3zl: tens of thousands).
- podman-portable oom and cleanstorm 53010195098: green.
- ci 52978432236: green, with TestDemote.

**The fairness change.**
- A thread that computes for more than 100 ms without a system call runs on CPU that interactive threads leave. This is like Linux's CFS favouring sleepers, but stricter.
- On a saturated host a CPU-bound container gets less than a fair share (0.4 to 1.6 of 4 cores next to pgbench above).
- Windows' balance-set manager still runs any thread Ready for about 4 s, so nothing starves outright.
- No CPU is reserved or capped. A busy container alone still gets every idle CPU, and `--cpus` / `--cpu-shares` jobs apply as before.

**Visible to the owner:** every container's busy threads run two levels below the engine's priority (Task Manager's thread view). The engine's process priority class is unchanged.
