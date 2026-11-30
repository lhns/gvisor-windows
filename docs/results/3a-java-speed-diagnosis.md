# 3a: where Java's time goes on Windows

Verdict: 74 to 92 % of every JVM run is the debugger handling faults that flip the JIT's writable and executable code cache between its writable view and its unpatched executable copy (ADR 0030), about 1 ms per copy, and native mode is the slowest because each of those debug events also makes the other threads lose their %fs base, which costs 1.4 more debug events per flip, and it sees about twice as many flips.

Node: `platform-java-within-10x`. Branch `java-speed`. Diagnosis only: counters and a CI job, no change to what the platform does.

## Setup

- New `windows-profile` job `javaprof` (inputs `javaprof_steps`, `javaprof_modes`, `javaprof_sides`, `javaprof_extra`). Each JVM step runs in its own `runsc.exe run` with `GVISOR_PROFSTATS=1`. The root is an erofs image of eclipse-temurin:21-jdk with the sources of `tools/windows/bench/apps/java.sh` compiled into `/jp`. Scripts are in `tools/windows/bench/javaprof/`. `step.sh` times the command inside the guest.
- `warm` steps first run an untimed `java -version` in the same sandbox, so the Sentry's text cache holds libjvm.so as it does in a long-lived engine. The counters of a warm step include that warm-up. The tables below subtract the cold `java -version` run's counters from them.
- New counters: every debug event by what it was and how long its handling took (from WaitForDebugEvent's return to ContinueDebugEvent's). Also W^X copies by size, `MapFile` by protection, `Unmap`, and the Sentry's `HandleUserFault`, handled or not. The existing switch and syscall counters are kept. `WINSTUB_WXWINDOW` changes the size of a W^X copy, for the A/B below.
- Run [46409111964](https://github.com/lhns/gvisor-windows/actions/runs/46409111964) on `5de734692`. Windows runner: Intel Xeon 6973P-C, 4 logical CPUs, all three modes one after the other. Linux: AMD EPYC 7763, 4 CPUs, docker with runc and with this branch's runsc (systrap, the runtime flags of `appspeed-linux`), median of three. One run per step on Windows.
- These factors are diagnostic. The CPUs differ, and the official factors are appspeed's (results 2y, one long-lived engine, a Podman container). Here the Linux runsc reference is slower than in 2y (java -version 0.12 s, javac 1.22 s, jshell 2.22 s against 0.08, 0.81 and 1.71 s).
- Control: javac without `GVISOR_PROFSTATS` took 72.3, 35.5 and 31.7 s, against 75.9, 28.3 and 35.2 s with it. The run-to-run spread is larger than what the counters cost.

## Guest time (s) and factor over Linux runsc

| step | Linux runc | Linux runsc | native | rewrite | rewrite-fxsave |
|---|---|---|---|---|---|
| java -version (cold sandbox) | 0.03 | 0.12 | 4.3 (36x) | 4.0 (33x) | 4.0 (33x) |
| java -version (warm) | 0.03 | 0.12 | 2.7 (22x) | 3.4 (29x) | 3.8 (31x) |
| javac B.java | 0.60 | 1.22 | 75.9 (62x) | 28.3 (23x) | 35.2 (29x) |
| javac Check.java | 0.72 | 1.34 | 81.2 (61x) | 40.4 (30x) | 39.5 (30x) |
| Check threads | 0.23 | 0.52 | 15.5 (30x) | 8.6 (16x) | 9.1 (17x) |
| jshell | 1.30 | 2.22 | 174.3 (78x) | 50.7 (23x) | 52.7 (24x) |

The same shape as 2y: native is the slowest at javac and jshell.

## Where the time goes

The counts below are per JVM run, with the warm-up subtracted. The time beside each count is the debugger's handling time for that kind of event. While a debug event is pending, Windows stops every thread of the stub process, so handling time is wall time for the whole guest process. "X flip" is a fetch fault on the writable view: a copy of up to 1 MiB is made and mapped read-execute. "W flip" is a write fault on that copy: the shared memory goes back, read-write. "Repairs" are native mode's lost %fs bases. "Other" covers every other debug event: faults forwarded to the Sentry, ud2 sites, %fs run by the debugger, and thread and process events.

| mode | step | guest s | X flips n / s | W flips n / s | %fs repairs n / s | other n / s | events / guest time |
|---|---|---|---|---|---|---|---|
| native | java -version | 4.3 | 2657 / 2.6 | 2475 / 0.3 | 2320 / 0.3 | 891 / 0.1 | 77 % |
| native | javac | 75.9 | 42904 / 45.0 | 42156 / 6.2 | 122691 / 13.1 | 2438 / 0.3 | 85 % |
| native | jshell | 174.3 | 103954 / 107.3 | 81764 / 12.4 | 261431 / 28.2 | 38425 / 5.2 | 88 % |
| native | threads | 15.5 | 9462 / 9.6 | 5592 / 0.9 | 16865 / 1.9 | 7407 / 1.1 | 87 % |
| rewrite | java -version | 4.0 | 2420 / 2.5 | 2298 / 0.4 | 0 | 1021 / 0.1 | 74 % |
| rewrite | javac | 28.3 | 21122 / 20.6 | 21046 / 3.6 | 0 | 1725 / 0.2 | 86 % |
| rewrite | jshell | 50.7 | 37013 / 37.0 | 31954 / 5.6 | 0 | 8340 / 1.3 | 87 % |
| rewrite | threads | 8.6 | 5854 / 5.7 | 4280 / 0.7 | 0 | 3889 / 0.6 | 82 % |
| rewrite-fxsave | java -version | 4.0 | 2424 / 2.4 | 2306 / 0.4 | 0 | 1000 / 0.1 | 74 % |
| rewrite-fxsave | javac | 35.2 | 23961 / 25.8 | 23396 / 4.3 | 0 | 2632 / 0.4 | 87 % |
| rewrite-fxsave | jshell | 52.7 | 39640 / 40.8 | 33895 / 6.1 | 0 | 9091 / 1.4 | 92 % |
| rewrite-fxsave | threads | 9.1 | 5886 / 6.1 | 4218 / 0.8 | 0 | 3908 / 0.6 | 82 % |

Costs per event, the same in every mode: an X flip takes 0.95 to 1.08 ms, a W flip 0.15 to 0.18 ms, a repair 0.11 ms. The Go CPU profile of native javac attributes the X flip mainly to the copy: `wxExec` 41.6 s, of which `newPrivate` (section creation and copy) 26.3 s, plus `runtime.memmove` 22.2 s.

What is small, per javac run:
- System calls: 15,000 to 18,000, all modes. At the 1 to 30 µs per round trip of results 1d, that is 0.5 s at most.
- Faults the Sentry handles: 2,100 to 3,200, 1.0 to 1.2 s.
- `MapFile`/`Unmap`: 0.3 s.
- Text patching: cached in warm steps. A cold sandbox's first `java -version` pays 0.76 s for 48 first-time patches, which a long-lived engine pays once.
- %fs by the debugger in rewrite modes (ADR 0030 `fsFault` and ud2 sites): about 500 events, under 0.1 s.

A bug that is small here: 2 to 4 % of the flip faults find their window already flipped by another thread's event (`av: to the Sentry, kind 8 on a wx view (copy true)`: 905 native, 122 rewrite, 658 rewrite-fxsave in javac). `wxExec` then returns false and the fault goes to the Sentry. Its `HandleUserFault` maps the range again through `MapFile` rwx, which puts back the writable view and causes one more copy. The write side does the same (`kind 1 on a wx view (copy false)`, about 300 to 400). Not fixed here: it is not where the time goes, and the mechanism below removes it.

## JVM-side A/Bs (javac B.java, guest s)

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

- The cost is JIT cost, not start-up cost. Without the JIT, native mode is at 1.2x Linux runsc and the rewrite modes at 4x. With C1 only, the time falls by 2 to 3x, with fewer flips (36,000 native and 30,500 rewrite, against 85,000 and 42,000).
- CDS, compressed class pointers and the size of the code cache change little.
- Fewer JVM threads (`ActiveProcessorCount=1`, Serial GC) cut 10 to 15 % in native mode. The repairs fall with them (105,880 against 122,691), but most of the cost stays. The repairs follow the flips, not the number of threads.

## Why native mode is the slowest

1. **Repairs.** In native mode the guest's %fs base is set with FSGSBASE, and Windows does not keep it across a debug event of another thread or a reschedule (the `repairFS` comment in `process_windows.go`). Every flip stops the process. Afterwards each thread that touches TLS in libjvm.so faults once and is repaired by one more debug event. That is 1.44 repairs per flip in javac (122,691 against 85,060) and 1.41 in jshell. With `-Xint` (few flips) there are almost none. Repairs alone are 13 s of javac and 28 s of jshell. The rewrite modes have no repairs, because their %fs accesses go through veneers.
2. **More flips.** Native javac sees about twice the flips of the rewrite modes (85,000 against 42,000 to 47,000; jshell 186,000 against 69,000 to 74,000). With C1 alone the ratio is 1.2. The two modes report the same CPUID to the guest. The likely cause is a feedback loop, not shown here: each stop is longer in native mode (flip plus repairs), so tiered compilation, which is driven by time and counters, keeps code longer in its profiled tiers and patches call sites and nmethods more often.

ADR 0030's per-%fs debug events do not exist in native mode and are not the cause.

## What would have to change to reach 10x

Flips are 70 to 90 % of every Java step in every mode, so the mechanism to change is the W^X flip itself. The estimates below come from the counts above: guest time minus the handling time of the events an option removes. They are conservative. They give no credit for the time Windows spends delivering and resuming each removed event outside the handler, the 8 to 15 % of guest time the handlers do not cover.

| step | native | rewrite | rewrite-fxsave |
|---|---|---|---|
| java -version, no flips | 1.2 s (9.6x) | 1.2 s (9.6x) | 1.2 s (9.8x) |
| javac, no flips | 11.9 s (9.8x) | 4.2 s (3.5x) | 5.1 s (4.2x) |
| javac Check.java, no flips | 15.9 s (11.9x) | 6.3 s (4.7x) | 6.0 s (4.5x) |
| threads, no flips | 3.8 s (7.2x) | 2.2 s (4.1x) | 2.3 s (4.3x) |
| jshell, no flips | 31.3 s (14.1x) | 8.1 s (3.6x) | 5.8 s (2.6x) |
| javac, flips kept but without the copy (remap only) | 37.2 s (31x) | 11.4 s (9.3x) | 13.8 s (11.3x) |

- Mapping that memory writable and executable at once (no flips, ADR 0031 option A) reaches 10x in the rewrite modes with room to spare. In native mode it is at the limit for javac and above it for javacheck and jshell by this conservative estimate. Native's remainder is the unmeasured per-event residue (11 s of javac), which should go with the events. The 64 KiB A/B below bounds it.
- Two views of the same memory, flipping without a copy (option B), keep every flip and every repair. That is not enough in any mode for javac.
- `java -version` is the tightest. Its 1.2 s without flips includes 0.76 s of cold text patching, which a long-lived engine pays once (warm: about 0.4 to 0.5 s, 3 to 4x). In 2y's engine, Windows java -version was 0.87 to 2.1 s against runsc's 0.08 s. With flips gone, 2y's own reference would still need about 0.8 s or less. This harness cannot show that, so the factor for `java -version` must be measured with appspeed after the change.

## Window-size A/B (`WINSTUB_WXWINDOW=65536`)

Pending: run 46415381894.

## Open

- Native mode's lost %fs base after debug events is a second cost. With flips gone it is small for Java, about 1.4 repairs for each remaining debug event. A program that faults often for other reasons pays it too.
- The fall-through of concurrent W^X faults to the Sentry (above) remains a bug while flips exist.
- The dev VM (rewrite-fxsave, no FSGSBASE and no XSAVE) was not measured. Its jshell timeout is the same flip cost on a slower CPU.
