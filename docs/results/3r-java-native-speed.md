# 3r: why Java was slower in native mode than in the rewrite modes

Verdict: native mode lost the guest threads' %fs bases at every debug event of another thread, and each lost base cost one more debug event, which stopped the other threads again. In a warm javac of Check.java that was 6,900 to 8,100 %fs repairs on top of about 2,200 other debug events. 99.7 % of them came after another thread's event, not after plain descheduling. The platform now reloads the base of every other thread in guest code while the process is stopped at a debug event (`preRepairOthers`). Repairs fall to 24 to 91 per run, and native javac and jshell are now as fast as the rewrite modes or faster: in the speed run 47101891530, javac of Check.java 1.84x gVisor on Linux native against 1.86x rewrite and 1.88x rewrite-fxsave (2.82x native before, run 47012754600), jshell 1.69x against 1.82x and 1.87x (2.64x before).

## Where native mode spent the time

javaprof, run [47097665670](https://github.com/lhns/gvisor-windows/actions/runs/47097665670) on origin/windows `4193bd973`. One `runsc.exe run` per step with `GVISOR_PROFSTATS=1`, each after an untimed `java -version`. Windows ran on an AMD EPYC 9V45 (4 CPUs). Single runs: the milliseconds are noisy (rewrite javacheck took 1671 ms with profstats and 2157 ms without), so the counts carry the argument.

| step | native ms | rewrite ms | native events (repairs) | rewrite events (%fs by the debugger) | other events, native / rewrite |
|---|---|---|---|---|---|
| javac Check.java | 2484 | 1671 | 9139 (6911, 716 ms) | 2691 (427) | 2228 / 2264 |
| jshell | 4398 | 3140 | 13880 (10497, 1127 ms) | 3963 (1114) | 3383 / 2849 |
| javac B.java | 2210 | 1824 | 8064 (6003, 620 ms) | 2449 (427) | 2061 / 2022 |
| javac Check.java, 1 CPU | 1718 | 1503 | 4523 (2635) | 2167 (395) | 1888 / 1772 |
| jshell, 1 CPU | 2882 | 2752 | 6636 (4101) | 3490 (995) | 2535 / 2495 |
| javac Check.java, serial GC, 2 compilers | 1625 | 1477 | 4232 (2277) | 2253 (395) | 1955 / 1858 |
| javac Check.java, `-Xint` | 2117 | 2426 | 1630 (38) | 2061 (423) | 1592 / 1638 |

- Everything but the repairs is the same in both modes: Sentry page faults (2156 / 2194 in javac), syscalls, text patching, thread events. There are no W+X events (ADR 0031) and no %fs from JIT code.
- The repairs' handler time alone (716 ms in javac, 1127 ms in jshell) is most of the gap to rewrite (813 ms, 1258 ms).
- Without the JIT (`-Xint`) there are almost no repairs, and native is the faster mode. With fewer threads (1 CPU, serial GC) there are fewer repairs and the gap shrinks.
- Repairs per debug event were 0.74 to 0.76 at full width. That is 3a's 0.66 per flip; the flips are gone (ADR 0031), the mechanism is not.

## Descheduling or other threads' events

Run [47100371429](https://github.com/lhns/gvisor-windows/actions/runs/47100371429) (commit `942a55e32`) splits each repair by whether the address space had any other debug event since the thread last came back from the Sentry or was last repaired:

| step | repairs after other events | repairs with none in between |
|---|---|---|
| javac Check.java | 8146 (841 ms) | 26 |
| jshell | 12553 (1287 ms) | 58 |
| javac Check.java, `WINSTUB_TRIPWIRE=0` | 6840 (692 ms) | 18 |

So a base is lost when Windows stops the process for a debug event and resumes it, not when it deschedules a thread. Every exception debug event freezes all threads of the process; those running guest code come back without their base, fault on their next %fs access, and that fault is a debug event that freezes the others again. The instrumentation callback (tripwire) is not the cause: with it off the picture is the same.

## The fix

While the process is stopped at a debug event, the debugger sends every other thread that runs guest code through its own repair routine (the per-thread `PgRepair` code that `repairFS` already uses: reload the base from the thread page, jump back). The threads are chosen as `interrupt` chooses them: request state 0, past ntdll's start-up, not asleep in the stub, not parked, rip in guest memory outside the stub code and the thread pages. A thread whose own event was already pending when it was redirected gets its rip back before that event is handled. It costs a GetThreadContext and a SetThreadContext per running guest thread per event, and no new debug event. Native mode only; `WINSTUB_FSPREREPAIR=0` turns it off.

Same run, native mode, off against on (rewrite mode on the same runner for reference):

| step | off ms | on ms | rewrite ms | events off / on (rewrite) | repairs off / on | bases reloaded ahead of a fault |
|---|---|---|---|---|---|---|
| javac Check.java | 2781 | 1865 | 1775 | 10438 / 2299 (2678) | 8172 / 24 | 1313 |
| javac Check.java, no profstats | 2573 | 1632 | 1842 | | | |
| jshell | 4575 | 3148 | 3223 | 15491 / 3378 (4083) | 12611 / 91 | 2021 |
| jshell, no profstats | 4409 | 3018 | 3567 | | | |

The debug events' handler time per run is higher than in rewrite mode (417 against 296 ms in javac) because of the context calls; the 427 %fs runs by the debugger that rewrite mode pays are absent.

## Speed (appspeed, official)

Speed run 47101891530 (windows-profile appspeed and pgstart, on f48697757; stage2-check 0 FAIL), raw factor over gVisor on Linux, median of 3:

| row | native | rewrite | rewrite-fxsave | native before (47012754600) |
|---|---|---|---|---|
| java -version | 3.44x | 5.22x | 5.67x | 3.67x |
| javac of Check.java | 1.84x | 1.86x | 1.88x | 2.82x |
| javac of the test program | 1.79x | 1.89x | 1.90x | 2.40x |
| jshell -q | 1.69x | 1.82x | 1.87x | 2.64x |

The two runs used different runners; the native-over-rewrite order is what changed: native was 1.4-1.5x the rewrite modes before and is now at or below them.

## CI on the change

All on f48697757: windows-platform 47101869446, windows-sentry-guests 47101874758, windows-runsc 47101880223, podman-windows (native, rewrite, rewrite-fxsave, with the Java check) 47101885972, windows-profile 47101891530. All success.

## Open

- Descheduling alone loses a base too, rarely (18 to 58 repairs per run with no other event in between, with or without the fix); those still go through `repairFS`.
- The 3a/3c observation that repairs "went with the flips" was this same mechanism: each flip was a debug event.

## Qualification (2026-12-14)

"Descheduling alone loses a base too, rarely" undercounts it. The counts above are of repairs, i.e. lost bases followed by an %fs access that faulted. TestFSBaseLostSilent (windows-platform 49333299838, 49336548500) counts every access after a loss: with 4 busy guest threads on 4 CPUs and no debug event at all, 500 to 6500 reads per 5 s went to the bare operand (about 25 to 60 losses per second per busy thread), always with base 0. Plain context switches drop the base; preRepairOthers only removes the losses that come from debug events, and when the bare operand is mapped a loss corrupts silently. Node platform-native-fs-base-lost-silent, fix proposed in ADR 0058.
