# 3a: where Java's time goes on Windows

Verdict: 77 to 92 % of javac, jshell and the threads test is the debugger flipping the JIT's writable and executable code cache between its writable view and its unpatched copy (ADR 0030), multiplied by false sharing in the 1 MiB copy window; native mode is the slowest because it also repairs %fs bases that Windows drops, at least 0.66 per flip, a cost that partly stays without flips; in a cold sandbox `java -version` is held instead by first-time text patching, and in a warm one it takes 0.26 to 0.34 s at 64 KiB against 0.75 to 2.8 s at 1 MiB.

Node: `platform-java-within-10x`. Branch `java-speed`. This is diagnosis only: counters, a CI job and an environment variable for measurement. Nothing the platform does by default changes.

## Setup

- **Job.** A new `windows-profile` job, `javaprof`, with inputs `javaprof_steps`, `javaprof_modes`, `javaprof_sides` and `javaprof_extra`. Each JVM step runs in its own `runsc.exe run` with `GVISOR_PROFSTATS=1`. The root is an erofs image of eclipse-temurin:21-jdk, with the sources of `tools/windows/bench/apps/java.sh` compiled into `/jp`. The scripts are in `tools/windows/bench/javaprof/`. `step.sh` times the command inside the guest.
- **Warm steps.** A `warm` step first runs an untimed `java -version` in the same sandbox. The Sentry's text cache then holds libjvm.so, as in a long-lived engine. A `wx<bytes>` flag sets `WINSTUB_WXWINDOW`, the size of a W^X copy, for that step only.
- **Counters.**
  - New: every debug event, by what it was and how long its handling took, from the return of WaitForDebugEvent to the return of ContinueDebugEvent.
  - New: W^X copies by size, `MapFile` by protection, `Unmap`, and the Sentry's `HandleUserFault`, handled or not.
  - Kept: the switch and syscall counters.
- **Runs.**
  - Sweep [46416871236](https://github.com/lhns/gvisor-windows/actions/runs/46416871236) on `55b3334ab`: windows-latest, AMD EPYC 7763, 4 logical CPUs. All window sizes and modes ran on that one runner.
  - Full step list and JVM A/Bs [46409111964](https://github.com/lhns/gvisor-windows/actions/runs/46409111964) on `5de734692`: Intel Xeon 6973P-C. Its `javaprof-linux` job is the Linux reference: AMD EPYC 7763 (the sweep's CPU model), docker with runc and with this branch's runsc (systrap, the runtime flags of `appspeed-linux`), median of three.
  - [46415381894](https://github.com/lhns/gvisor-windows/actions/runs/46415381894): 64 KiB on an AMD EPYC 9V74. javac and jshell are within 15 % of the sweep. The threads test is not: native 6.8 s against 4.3 s, because of the race described below.
  - [46406737973](https://github.com/lhns/gvisor-windows/actions/runs/46406737973) failed on a harness bug (an empty argument) and has no data.
- **Diagnostic factors.** These factors are diagnostic. The official ones are appspeed's (results 2y: one long-lived engine, Podman containers, a Linux runsc on another CPU that was faster: 0.08, 0.81 and 1.71 s against 0.12, 1.22 and 2.22 s here).
- **Control.** javac without `GVISOR_PROFSTATS` took 72.3, 35.5 and 31.7 s, against 75.9, 28.3 and 35.2 s with it (46409111964). The spread between runs is larger than what the counters cost.

## Guest time by W^X window size (s, factor over Linux runsc on the same CPU model)

Linux runsc: `java -version` 0.12 s, javac 1.22 s, `Check threads` 0.52 s, jshell 2.22 s. Linux runc: 0.03, 0.60, 0.23 and 1.30 s.

| mode | window | java -version (cold sandbox) | javac | threads | jshell |
|---|---|---|---|---|---|
| native | 1 MiB (today) | 1.35 (11x) | 95.8 (79x) | 19.6 (38x) | 239.9 (108x) |
| native | 64 KiB | 1.00 (8.3x) | 14.4 (11.8x) | 4.3 (8.3x) | 36.0 (16.2x) |
| native | 16 KiB | 1.22 (10x) | 13.4 (11.0x) | 3.8 (7.4x) | 34.0 (15.3x) |
| native | 4 KiB | 0.93 (7.7x) | 12.2 (10.0x) | 14.5 (28x) | 32.4 (14.6x) |
| rewrite | 1 MiB (today) | 3.73 (31x) | 31.4 (26x) | 4.8 (9.3x) | 80.8 (36x) |
| rewrite | 64 KiB | 1.05 (8.7x) | 6.5 (5.4x) | 2.5 (4.9x) | 17.5 (7.9x) |
| rewrite | 16 KiB | 1.05 (8.7x) | 5.7 (4.7x) | 5.2 (10x) | 17.9 (8.0x) |
| rewrite | 4 KiB | 1.05 (8.7x) | 6.1 (5.0x) | 12.5 (24x) | 17.7 (8.0x) |
| rewrite-fxsave | 1 MiB (today) | 3.67 (30x) | 33.4 (27x) | 4.8 (9.2x) | 48.9 (22x) |
| rewrite-fxsave | 64 KiB | 1.08 (8.9x) | 6.4 (5.2x) | 2.6 (5.0x) | 16.9 (7.6x) |
| rewrite-fxsave | 16 KiB | 1.05 (8.7x) | 5.6 (4.6x) | 2.1 (4.0x) | 14.9 (6.7x) |
| rewrite-fxsave | 4 KiB | 1.06 (8.7x) | 6.1 (5.0x) | 17.1 (33x) | 16.0 (7.2x) |

Today's shape is the same as in 2y: native is the slowest at javac and jshell. One run per cell. The cold `java -version` pays 0.76 to 1.3 s of first-time text patching (libjvm.so), which a long-lived engine pays once.

## Where the time goes (sweep, per JVM run)

While a debug event is handled, Windows stops every thread of the stub process, so handling time is wall time for the whole guest process. The event kinds:
- X flip: a fetch fault on the writable view; a copy of the window is made and mapped read-execute.
- W flip: a write fault on that copy; the shared memory goes back, read-write.
- Repair: in native mode, a thread's lost %fs base is restored.
- Other: every other debug event, including faults forwarded to the Sentry.

The counts of warm steps include the untimed warm-up `java -version` (at 1 MiB about 4,600 flip events and 2.4 s; at 64 KiB about 200 events).

| mode | window | step | guest s | X flips n / s | W flips n / s | repairs n / s | other n / s |
|---|---|---|---|---|---|---|---|
| native | 1 MiB | javac | 95.8 | 74791 / 57.1 | 74459 / 10.1 | 142409 / 14.8 | 2659 / 0.3 |
| native | 64 KiB | javac | 14.4 | 11165 / 2.0 | 10728 / 1.1 | 57097 / 5.8 | 2132 / 0.2 |
| native | 1 MiB | jshell | 239.9 | 187679 / 151.0 | 168113 / 24.6 | 325187 / 33.9 | 29464 / 4.1 |
| native | 64 KiB | jshell | 36.0 | 32517 / 6.4 | 24106 / 2.7 | 127602 / 15.2 | 4048 / 0.5 |
| rewrite | 1 MiB | javac | 31.4 | 28648 / 23.6 | 28391 / 4.7 | 0 | 3078 / 0.4 |
| rewrite | 64 KiB | javac | 6.5 | 10933 / 2.3 | 9925 / 1.2 | 0 | 2631 / 0.3 |
| rewrite | 1 MiB | jshell | 80.8 | 71478 / 60.0 | 59400 / 10.7 | 0 | 19512 / 3.2 |
| rewrite | 64 KiB | jshell | 17.5 | 34680 / 7.6 | 23643 / 3.0 | 0 | 5800 / 0.7 |
| rewrite-fxsave | 1 MiB | javac | 33.4 | 30533 / 22.8 | 29744 / 5.0 | 0 | 3528 / 0.4 |
| rewrite-fxsave | 64 KiB | javac | 6.4 | 10887 / 2.2 | 9930 / 1.2 | 0 | 2725 / 0.3 |

Run 46409111964 (Xeon, 1 MiB) gives the same picture for every step. Handling time was 74 to 92 % of guest time, for example native javac: 45.0 s of X flips, 6.2 s of W flips and 13.1 s of repairs in 75.9 s.

- **What a flip costs.**
  - An X flip costs about 1 ms with a 1 MiB window and 0.2 ms with a 64 KiB window. The Go CPU profile of native javac puts it in the copy: `wxExec` 41.6 s, of which `newPrivate` (section and copy) is 26.3 s, plus `runtime.memmove` 22.2 s.
  - A W flip costs 0.1 to 0.18 ms. A repair costs 0.1 ms.
- **False sharing.** A small window also flips far less often. A 1 MiB window holds code the JVM runs (interpreter, stubs, hot nmethods) next to code it is writing, so each write phase stops the executing threads too. Native javac goes from 149,000 flip events to 22,000. A cold `java -version` at 64 KiB has about 200 flip events. At 1 MiB its count varies between runs: 458 in native and 4,700 in the rewrite modes in the sweep, and 4,700 to 5,100 in every mode in run 46409111964.
- **4 KiB windows** make the threads test 3 to 6 times slower. Eight threads run the same code, so they fault on the same window at the same time. The second fault finds the window already flipped, so `wxExec` returns false and the fault goes to the Sentry. `HandleUserFault` then maps the range again through `MapFile` rwx, which undoes the copy. At 4 KiB: native threads 56,525 X flips and 11,939 faults sent to the Sentry. At 64 KiB the threads test still loses 46 % of its X flips to this race in native mode (2,367 of 5,177). Run 46415381894 lost 53 % (7,494 of 14,070) and took 6.8 s instead of 4.3 s. javac and jshell lose under 3 %.
- **What is small**, per javac run:
  - System calls: 12,000 to 19,000. At 1 to 30 Âµs per round trip (results 1d), that is at most 0.5 s.
  - Faults the Sentry handles: 2,000 to 2,600, taking 1.0 to 1.3 s.
  - `MapFile` and `Unmap`: 0.3 s.
  - %fs run by the debugger in the rewrite modes (ADR 0030 `fsFault` and ud2 sites): about 500 events, under 0.1 s.

### Time attribution: java -version and javac (sweep)

Each cell is count / seconds. Debug events stop the whole stub process. Sentry page faults (`HandleUserFault`) stop only the faulting thread. Text patching runs inside those faults' `MapFile`, so the two overlap. System calls are counts only; at 1 to 30 µs each they add up to 0.5 s at most. javac's counts have the cold `java -version` run's counts subtracted (its warm-up). The last column is all debug-event handling and its share of guest time. The rest is guest code, system calls, the Sentry, and Windows delivering and resuming events outside the handler: 11 to 45 % of javac.

| mode | window | step | guest s | X flips | W flips | repairs | %fs by the debugger | events to the Sentry | Sentry page faults | text patching | syscalls | debug events s (share) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| native | 1 MiB | java -version | 1.35 | 231 / 0.15 | 227 / 0.05 | 622 / 0.08 | 0 / 0.00 | 445 / 0.05 | 445 / 1.00 | 90 / 1.20 | 2343 | 0.34 (25 %) |
| native | 1 MiB | javac | 95.84 | 74560 / 56.95 | 74232 / 10.01 | 141787 / 14.75 | 0 / 0.00 | 2131 / 0.25 | 2131 / 0.23 | 16 / -0.00 | 16445 | 81.95 (86 %) |
| rewrite | 1 MiB | java -version | 3.73 | 2420 / 2.05 | 2299 / 0.39 | 0 / 0.00 | 238 / 0.02 | 711 / 0.11 | 711 / 1.07 | 90 / 1.31 | 2432 | 2.58 (69 %) |
| rewrite | 1 MiB | javac | 31.40 | 26228 / 21.59 | 26092 / 4.30 | 0 / 0.00 | 327 / 0.04 | 1719 / 0.20 | 1719 / 0.19 | 16 / -0.01 | 12831 | 26.13 (83 %) |
| rewrite-fxsave | 1 MiB | java -version | 3.67 | 2393 / 2.01 | 2274 / 0.39 | 0 / 0.00 | 238 / 0.03 | 696 / 0.11 | 696 / 1.05 | 90 / 1.26 | 2422 | 2.54 (69 %) |
| rewrite-fxsave | 1 MiB | javac | 33.45 | 28140 / 20.79 | 27470 / 4.62 | 0 / 0.00 | 357 / 0.04 | 2171 / 0.25 | 2171 / 0.29 | 16 / 0.02 | 12876 | 25.70 (77 %) |
| native | 64 KiB | java -version | 1.00 | 108 / 0.02 | 100 / 0.01 | 244 / 0.02 | 0 / 0.00 | 450 / 0.05 | 450 / 0.92 | 90 / 1.13 | 2350 | 0.11 (11 %) |
| native | 64 KiB | javac | 14.39 | 11057 / 1.93 | 10628 / 1.05 | 56853 / 5.76 | 0 / 0.00 | 1615 / 0.17 | 1615 / 0.10 | 16 / -0.04 | 11724 | 8.90 (62 %) |
| rewrite | 64 KiB | java -version | 1.05 | 109 / 0.02 | 101 / 0.01 | 0 / 0.00 | 238 / 0.03 | 449 / 0.05 | 449 / 1.01 | 90 / 1.26 | 2367 | 0.11 (11 %) |
| rewrite | 64 KiB | javac | 6.53 | 10824 / 2.24 | 9824 / 1.20 | 0 / 0.00 | 232 / 0.02 | 1646 / 0.19 | 1646 / 0.20 | 16 / 0.03 | 12174 | 3.66 (56 %) |
| rewrite-fxsave | 64 KiB | java -version | 1.08 | 110 / 0.02 | 102 / 0.01 | 0 / 0.00 | 257 / 0.03 | 448 / 0.05 | 448 / 1.01 | 90 / 1.26 | 2385 | 0.11 (11 %) |
| rewrite-fxsave | 64 KiB | javac | 6.38 | 10777 / 2.13 | 9828 / 1.18 | 0 / 0.00 | 237 / 0.02 | 1717 / 0.20 | 1717 / 0.20 | 16 / 0.03 | 11902 | 3.53 (55 %) |

- **`java -version` is not held by flips at 64 KiB:** 0.11 s of debug events in 1.0 s. Text patching (1.1 to 1.3 s, overlapping the 450 Sentry page faults of 0.9 to 1.0 s) is what holds it in a cold sandbox. The warm repeats below show what is left once the text cache holds libjvm.so.
- **javac at 64 KiB:** flips are 3.0 to 3.4 s. In native mode the repairs are another 5.8 s. 2.9 to 5.5 s are not covered by any handler.

## JVM-side A/Bs (javac B.java at 1 MiB, run 46409111964, guest s)

| variant | Linux runc | Linux runsc | native | rewrite | rewrite-fxsave |
|---|---|---|---|---|---|
| default | 0.60 | 1.22 | 75.9 | 28.3 | 35.2 |
| `-Xint` | 1.42 | 1.88 | 2.3 | 7.6 | 7.5 |
| `-XX:TieredStopAtLevel=1` (C1 only) | 0.49 | 1.03 | 27.6 | 14.7 | 18.4 |
| `-XX:ActiveProcessorCount=1` | 0.60 | 1.13 | 65.9 | 25.9 | 19.5 |
| `-XX:+UseSerialGC -XX:CICompilerCount=2` | 0.61 | 1.13 | 68.1 | 26.5 | 26.6 |
| `-XX:-UseCompressedClassPointers` | 0.67 | 1.27 | 67.4 | 35.8 | 32.4 |
| `-Xshare:off` | 0.65 | 1.27 | 69.3 | 31.2 | 31.8 |
| `-XX:ReservedCodeCacheSize=32m` | 0.63 | 1.24 | 83.1 | 33.5 | 29.3 |

- **The cost is the JIT, not start-up.** Without the JIT, native javac is at 1.2x Linux runsc and the rewrite modes at 4x. With C1 only, the time falls by 2 to 3x, with fewer flips.
- **The JVM flags change little.** CDS, compressed class pointers and the code cache size change the time by little; fewer JVM threads by 10 to 15 %.

## Why native mode is the slowest

1. **Repairs.**
   - **The cause.** In native mode the guest's %fs base is set with FSGSBASE, and Windows does not keep it: the base is lost when a thread is descheduled and when another thread's debug event is handled (`repairFS`, `process_windows.go`). Each lost base costs the next %fs access a fault and a debug event.
   - **Before.** At 1 MiB, 142,000 repairs take 14.8 s of javac and 325,000 take 33.9 s of jshell.
   - **How many follow the flips.** Going from 1 MiB to 64 KiB removes 127,000 flips from javac and 85,000 repairs: 0.67 repairs per flip. jshell gives 0.66.
   - **What is left.** At 64 KiB there are still 57,000 repairs (5.8 s) in javac and 128,000 (15.2 s) in jshell. That is 2.1 to 2.4 per remaining event. Two readings fit, and this run cannot tell them apart. In the first, most repairs come from descheduling and stay without flips. In the second, repairs feed each other: each repair is a debug event, which can drop the other threads' bases again. The 42,000 and 90,000 repairs that the estimates below keep come from extrapolating 1 MiB and 64 KiB to zero flips, two points.
   - **Without the JIT,** native javac has almost no repairs and runs at 1.2x runsc. The rewrite modes have none, because their %fs accesses go through veneers.
2. **More flips at 1 MiB.** Native javac sees 149,000 flip events against 57,000 to 60,000 in the rewrite modes. With C1 only the ratio is 1.2. Both modes report the same CPUID to the guest. The likely cause is feedback, not shown here: each stop lasts longer in native mode (flip plus repairs), so tiered compilation keeps code longer in its profiled tiers and patches call sites more often. At 64 KiB the flip counts of all three modes are close: 22,000, 21,000 and 21,000.

ADR 0030's per-%fs debug events exist only in the rewrite modes and are under 0.1 s. They are not the cause.

## What would have to change to reach 10x

| step | native | rewrite | rewrite-fxsave |
|---|---|---|---|
| today, 1 MiB | 11x / 79x / 38x / 108x | 31x / 26x / 9.3x / 36x | 30x / 27x / 9.2x / 22x |
| 64 KiB window (measured) | 8.3x / 11.8x / 8.3 to 13x / 16.2x | 8.7x / 5.4x / 4.9x / 7.9x | 8.9x / 5.2x / 5.0x / 7.6x |
| no flips (estimate) | ~8x / 4.6 to 8x / 3.3 to 4.6x / 5.3 to 10x | ~8.4x / ~2.5x / ~2.4x / ~3.1x | ~8.6x / ~2.5x / ~2.5x / ~2.9x |

Order in each cell: java -version / javac / threads / jshell.

- **How "no flips" is estimated.** From the 64 KiB run: guest time minus the flip events' handling time.
  - Native, upper end: minus only the repairs that follow flips (0.66 per flip). Lower end: minus all the repairs too, the second reading above.
  - No credit is given for the time Windows spends delivering and resuming each removed event outside the handler; native javac leaves 5.4 s that no handler covers.
  - Native threads under the 64 KiB window is a range over the two runs (the race).
- **The 64 KiB window alone** (no new mechanism, a constant) brings the rewrite modes within 10x on all four steps. Native mode stays above 10x for javac and jshell.
- **Removing the flips** (ADR 0031) puts every rewrite-mode step at 2.4 to 3.1x, except `java -version`. Native mode lands at 3.3 to 10x. The upper end holds if the repairs that do not follow flips stay: about 42,000 (4.3 s) per javac and 90,000 (10.7 s) per jshell, extrapolated. Meeting the limit with a margin in native mode needs a second change: %fs base repairs that need no debug event, or a fall-back to rewrite mode.
- **`java -version` is not held by flips at 64 KiB** (about 200). See the attribution table. Warm repeats ([46421655210](https://github.com/lhns/gvisor-windows/actions/runs/46421655210), AMD EPYC 9V74, three per mode, the text cache already holding libjvm.so): at 64 KiB 0.26 to 0.27 s native and 0.30 to 0.34 s in the rewrite modes, which is 2.2 to 2.8x of this Linux runsc and 3.3 to 4.2x of 2y's 0.08 s. At 1 MiB they take 0.75 to 2.8 s and vary a lot. The rest of the warm run is still 61 first-time patches of the guest's other libraries (0.8 to 0.9 s, done before the timer starts) and about 180 read faults taking 0.55 s.

## Open

- The fall-through of concurrent W^X faults to the Sentry, described above, is a bug while flips exist. It does not matter for javac and jshell (under 3 % of X flips). It matters for code that many threads run at once: 46 to 53 % of the threads test's X flips at 64 KiB, and more with smaller windows.
- The dev VM (rewrite-fxsave, no FSGSBASE and no XSAVE) was not measured. Its jshell timeout fits the flip cost on a slower CPU.
