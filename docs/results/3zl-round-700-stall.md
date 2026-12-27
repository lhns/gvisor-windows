# 3zl: The round-700 stall was the debugger loops' 100 ms polls

Verdict: every stub's debugger loop polled `WaitForDebugEvent` every 100 ms on a goroutine locked to its own thread. Each timeout makes the Go scheduler hand a P to that thread and back, and queue it with every task. At cleanstorm's round 700, about 1,400 stubs (idle and pooled ones included) kept about 1,400 such wakeups runnable: the run queue was full before a single cleanup fired, and the engine stopped answering. With guest threads spinning on the CPUs, every handoff also waited behind them, so runsc got almost no CPU and the queue never drained (the stuck legs). The loops now wait without a timeout. Round 700 stalled in 0 of 18 legs (v0.11.0: 8 of 9 stalled, 1 stuck), the slowest `podman info` was 1.15 s, and host commit peaked at about 10 GB instead of 31 to 34 GB: the memory climb came from processes piling up behind the slow engine. Round 1,400 is the new host-commit edge.

Node `platform-commit-edge-stuck-engine`. Branches `edge-stuck-gate` (the gate), `edge-stuck-fix` (merged), `edge-stuck-inf` (the measurement of the no-timeout wait), `dialunix-shutdown` (merged with it), `hotfix-v0111` (the same commits on v0.11.0's engine 370605f79f). podman-portable `cleanstorm-gate700` (round 700 gated, round 1,400 info).

## Evidence for the cause

Goroutine dumps, runnable goroutines grouped by where they stand:

| dump | runnable | debugger loops back from their 100 ms wait, locked to a thread | scheduler |
|---|---|---|---|
| round 700 before the cleanups fired, guest idle (edge-stuck-data-51784587708-rewrite, 12:53:06) | 1,422 | 1,413 | run queue 700 to 1,100, 4 Ps busy, runsc about 1 core |
| v0.10.0's red stuck leg (workloads 51232176506, job 158262008479) | 1,734 | 1,007 (1,021 locked in all) | stubs 3.79 cores user, runsc 0.03 |
| v0.11.0's stuck leg (cleanstorm 51928987964, job 160553504531) | 2,080 | 1,215 (1,263 locked in all) | stubs 3.85 cores, runsc 0.01 |
| with the fix, round 700 (edge-stuck-data-52154359422-*) | 22 to 52 | 0 runnable; about 1,380 in their wait | run queue 0, Ps idle |

The 621 goroutines once seen queued on the calibrated clock lock (3zj) were tasks waiting behind that queue, not a cause. The hot stub threads of the stuck legs ran inside the guest's podman binary, at the same offset in every process.

## The gate: idlefork

`test/guests/idlefork.c`, step "Idle processes do not slow the Sentry" of windows-sentry-guests: a process's `getppid` calls alone, then with 800 children idle in `read`, each also with 4 threads spinning in user mode. Gated on the slowest call: at most 10 ms idle, at most 300 ms with the spinners.

| build | run | slowest call, idle | slowest call, idle + spinners | calls/s, idle + spinners (alone + spinners) |
|---|---|---|---|---|
| 100 ms polls (before) | 52154293408, 52158729127 (step failed, 3 modes) | 18 to 30 ms | 4.5 to 8.0 s | 338 to 7,601 (12,365 to 662,142) |
| 5 s polls | 52154308597, 52158736362 | 0.4 to 2.1 ms | 316 to 982 ms | 2,932 to 60,560 (12,752 to 541,677) |
| no timeout | 52158743133, 52162798338 | 0.2 to 1.7 ms | 32 to 68 ms | 24,150 to 790,093 (16,309 to 768,355) |

5 s polls cleared cleanstorm but still cut the spinner phase 10- to 100-fold; with no timeout it matches the run without children, so the residual was the polls and the loop now waits with none. Every release terminates the stub (`kill`), whose exit event ends the loop; a stub whose exit event never comes is abandoned by `kill` after 10 s, as before. The rate ratio without spinners (0.80 to 0.83 before, 1.22 after) did not separate the builds and is reported only.

## cleanstorm

| engine | run | round 700: stalled legs, slowest info | round 1,400 (info) |
|---|---|---|---|
| 5 s polls | 52154339980, 52154351243, 52154359422 | 0 of 9, 0.37 to 1.15 s | not run |
| no timeout, windows batch b6c9c946c6 | 52163077578 | 0 of 3, 0.34 to 0.72 s | 0 of 3 stalled, 0.63 to 1.97 s |
| no timeout, hotfix-v0111 06c2c94e84 | 52163063382, 52163071703 | 0 of 6, 0.42 to 0.96 s | 1 of 6 stalled (rewrite-fxsave, classed memory, commit 31.6 of 32.8 GB; the commit floor engaged, 1 podman cleanup killed, answered again at the recovery probe in 0.59 s), others 1.49 to 3.32 s |

Every leg: no-wedge, no-livelock (no stall in rounds 200 to 700), no-starvation, no-engine-death and engine-alive-at-end pass. At round 1,400 host commit peaks at 10.6 to 18.8 GB at the cleanup peak, so the 16 GB runner's commit edge (ADR 0074's floor) now sits between 1,400 and the next step.

## Other gates

- ci 52162802497 (windows batch) and 52163083812 (hotfix): green; job times as before the change (podman acceptance steps within a few seconds of ci 52139416563, TestFSSampledPoison runs and passes, 2.04 s).
- Merge speed gate: 52163094974 (against de51ae726f) and 52163088787 (hotfix, against v0.11.0's 370605f79f): PASS, 0 FAIL.
- DialUnix: after SIGTERM, init's FSContext had no root and a forwarder's dial walked from the empty root (nil dereference, runsc down in job 160553504531's log); it now fails with an error (TestGuestRootExiting, windows-sentry 52154828073).

## Open

- Busy guests can still slow the engine: with 4 spinning threads, idlefork's calls drop from about 1.4 million to tens of thousands per second in some legs even without children (runsc and the stubs share BelowNormal; a P blocked in a host wait is taken back only by sysmon). Node `platform-busy-guest-engine-share`.
- Round 1,400 at the commit edge stalled once in 6 legs and recovered; the floor did its job.
