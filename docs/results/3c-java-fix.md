# 3c: Java within ten times Linux

Verdict: with writable and executable memory mapped as one read-write-execute view (ADR 0031), java -version, javac, jshell and the threads test take 1.5 to 4.3 times as long as Linux runsc in every mode (appspeed, median of 3), down from 10.9 to 114 times, so all are within the 10x limit; the raw-syscall tripwire, now on by default, costs nothing measurable: with it off, the apps change by no more than the noise between runs (up to 11 %, in no consistent direction, against 4 to 5 % for the CPU loop alone).

Nodes: `platform-wx-window-64k`, `platform-wx-single-view`, `platform-tripwire-in-releases`, `platform-java-within-10x`. Branch `wx-fix`.

## What changed

1. **64 KiB window** (`559e6c8e2`). The W^X copy window dropped from 1 MiB to 64 KiB, and a stale W^X fault now runs again instead of going to the Sentry. Before, a second thread's fetch fault on a window that another thread had already copied went to the Sentry, whose `MapFile` rwx undid the copy (results 3a). This was the interim step; step 3 replaced it in the same branch, so it was not measured on its own here. Its numbers are results 3a's 64 KiB rows.
2. **Tripwire on by default** (`2df3c4b7a`). The raw-syscall tripwire is on unless `WINSTUB_TRIPWIRE=0`.
   - Releases build runsc.exe from source (`release.yml`, `build-bin.ps1`), so the default reaches them.
   - podman-portable also builds runsc.exe from source, at a pinned commit, so it gets the tripwire when the pin moves past `2df3c4b7a`.
   - The windows-platform and windows-sentry-guests workflows no longer set the variable; they test the default.
3. **One read-write-execute view** (`47cc61425`, ADR 0031).
   - The memory file's extents are sections created `PAGE_EXECUTE_READWRITE`. The Sentry's own view stays read-write.
   - A guest mapping that is writable and executable is one view of the shared memory, mapped `PAGE_EXECUTE_READWRITE`.
   - `wxExec`, `wxWrite`, the view's `wx` fields and `WINSTUB_WXWINDOW` are gone; nothing needed the copy any more.
   - `fsFault` (an %fs instruction in such memory, rewrite mode) now tests for an rwx view.
   - The stale-copy hazard is gone: what executes is the shared memory. `TestWriteExecute` now runs code that the Sentry wrote, with no guest write and no new mapping.
   - The text cache no longer drops an address space that runs JIT code. That rule dates from when the copies were patched.
   - The javaprof job has a step that fails if a JVM run counts any W^X event.
4. **Measurement inputs** (`38c9ee329`, `eab67893c`). windows-profile has a new `appspeed_runs` input, a list of `mode[:label[:K=V+K=V]]`. It times a mode with extra environment on the same runner.
   - The first run of the tripwire A/B lost every `WINSTUB_TRIPWIRE=0` run: runsc exited with 128 at engine start.
   - The cause was the harness. Setting `ProcessStartInfo.Environment` in `run-as-standard-user.ps1` hands the runner's own environment, its `LOCALAPPDATA` included, to the standard user, and runsc keeps its state under `LOCALAPPDATA`.
   - The environment is now an argument of `apps-run.ps1` instead.

## Java against Linux runsc (appspeed, official)

Run [46493300241](https://github.com/lhns/gvisor-windows/actions/runs/46493300241), `jobs=javaprof,appspeed` on `59de29a16`.
- Windows runner: AMD EPYC 9V74, 4 logical CPUs. Linux runsc runner: Intel Xeon 6975P-C.
- Median of 3, each step in a fresh container of one long-lived engine.
- CPU loop: 9.7 s (native), 11.7 s (rewrite) and 12.4 s (rewrite-fxsave) on Windows, against 7.59 s on Linux runsc. That is a CPU ratio of 1.28, 1.54 and 1.63x: here the Windows CPU is the slower one.

"Before" is results 2y (run [46282322727](https://github.com/lhns/gvisor-windows/actions/runs/46282322727), 1 MiB window, on another pair of runners where the Windows CPU was faster: CPU ratio 0.55 to 0.64x). Each cell is the factor over Linux runsc, then the CPU-normalised factor. The limit is 10x.

| step | native before | native after | rewrite before | rewrite after | rewrite-fxsave before | rewrite-fxsave after |
|---|---|---|---|---|---|---|
| java -version | 10.9x (19.7x) | **3.4x** (2.7x) | 25.2x (39.5x) | **4.1x** (2.7x) | 26.4x (43.5x) | **4.3x** (2.6x) |
| javac of Check.java | 114.3x (206.9x) | **3.0x** (2.4x) | 39.3x (61.4x) | **1.9x** (1.3x) | 59.2x (97.6x) | **1.9x** (1.2x) |
| Check threads, 8 threads | 32.7x (59.1x) | **1.6x** (1.3x) | 16.6x (26.0x) | **1.6x** (1.1x) | 16.3x (26.8x) | **1.5x** (0.9x) |
| jshell -q, one println | 99.1x (179.4x) | **2.8x** (2.2x) | 54.6x (85.4x) | **1.9x** (1.3x) | 49.1x (81.0x) | **1.9x** (1.2x) |
| javac of the test program | 101.5x (183.7x) | 2.6x (2.1x) | 34.9x (54.5x) | 2.0x (1.3x) | 37.1x (61.1x) | 2.0x (1.2x) |
| java: 8 threads LongStream + 2M HashMap ops | 26.1x (47.3x) | 2.2x (1.7x) | 28.5x (44.6x) | 3.5x (2.3x) | 9.5x (15.6x) | 3.0x (1.9x) |
| Check gc 30 (wall) | 1.2x | 1.0x | 1.1x | 1.0x | 1.1x | 1.0x |

- Linux runsc reference: java -version 0.07 s, javac of Check.java 0.71 s, threads 0.43 s, jshell 1.36 s.
- Windows, native / rewrite / rewrite-fxsave:
  - `java -version`: 0.24 / 0.29 / 0.30 s.
  - javac of the test program: 1.63 / 1.24 / 1.22 s.
  - jshell: 3.77 / 2.62 / 2.59 s.
- Native is still the slowest mode for javac and jshell, by about 1.5x over rewrite. It is no longer far behind.
- Outside Java this run matches 2y's shape. One exception: native TPC-B is 3 % of runsc against 2y's 22 %. Its three runs were 4.6, 78 and 168 tps, and the third native `pg_test_fsync` run fell to 66 ops/s, so the run's durable writes were noisy. The tripwire run below has native TPC-B at 33 %.

## Diagnostic: per JVM run (javaprof, same run)

Each step runs in its own `runsc.exe run` with `GVISOR_PROFSTATS=1`, one run per step. Guest ms, and the factor over that job's Linux runsc (systrap, median of 3). The CPUs differ: AMD EPYC 9V45 on Windows, EPYC 9V74 on Linux. The 3a "before" columns are from the 64 KiB and 1 MiB sweeps.

| step | Linux runsc | native | rewrite | rewrite-fxsave | 3a 64 KiB (n / rw / fx) | 3a 1 MiB (n / rw / fx) |
|---|---|---|---|---|---|---|
| java -version, cold sandbox | 122 | 551 (4.5x) | 583 (4.8x) | 624 (5.1x) | 8.3 / 8.7 / 8.9x | 11 / 31 / 30x |
| java -version, warm | 117 | 183 (1.6x) | 231 (2.0x) | 239 (2.0x) | 2.2 to 2.8x | 6 to 23x |
| javac | 1178 | 1248 (1.06x) | 949 (0.81x) | 994 (0.84x) | 11.8 / 5.4 / 5.2x | 79 / 26 / 27x |
| threads | 555 | 563 (1.01x) | 537 (0.97x) | 556 (1.0x) | 8.3 to 13 / 4.9 / 5.0x | 38 / 9.3 / 9.2x |
| jshell | 2128 | 2854 (1.34x) | 2017 (0.95x) | 1962 (0.92x) | 16.2 / 7.9 / 7.6x | 108 / 36 / 22x |

- javac without `GVISOR_PROFSTATS`: 1085, 897 and 902 ms.
- **No W^X events.** The new check step passed: no JVM run counted a W^X copy or flip.
- **No %fs from JIT code.** In the rewrite modes, no event ran an %fs instruction from writable and executable memory. HotSpot's generated code does not use %fs; its %fs sites were 465 ud2 sites in libraries, 26 ms per javac.

### Native %fs base repairs

| step | repairs now | 3a at 64 KiB | 3a at 1 MiB |
|---|---|---|---|
| javac (warm, counts include the warm-up `java -version`) | 4,264 (0.26 s) | 57,097 (5.8 s) | 142,409 (14.8 s) |
| jshell (warm) | 11,938 (0.65 s) | 127,602 (15.2 s) | 325,187 (33.9 s) |
| threads (warm) | 2,044 (0.11 s) | n/a | n/a |
| java -version (cold / warm) | 27 / 80 | 244 | 622 |

Results 3a could not tell whether the repairs that remain without flips come from descheduling, so stay, or from repairs feeding each other, so go with the flips. They went: 93 % fewer per javac, 91 % fewer per jshell. Native needs no second mechanism to meet the limit.

## Tripwire cost

Run [46502353954](https://github.com/lhns/gvisor-windows/actions/runs/46502353954), `jobs=appspeed` on `eab67893c`.
- Each mode ran twice on one runner (AMD EPYC 9V45, 4 logical CPUs): once as released (tripwire on), once with `WINSTUB_TRIPWIRE=0`. The order was native, native off, rewrite-fxsave, rewrite-fxsave off.
- Rewrite mode has no pair here; it runs the same callback as the other two. The first attempt in 46493300241 lost its off runs to the harness bug above.
- Medians of 3. The ratio is the value with the tripwire over the value without; for times, above 1 means slower with the tripwire; for rates, below 1 does.

| workload | native on | native off | on / off | rewrite-fxsave on | rewrite-fxsave off | on / off |
|---|---|---|---|---|---|---|
| pgbench -S, read-only (tps) | 31845 | 32136 | 0.99 | 30634 | 33822 | 0.91 |
| pgbench TPC-B (tps) | 513 | 503 | 1.02 | 515 | 498 | 1.03 |
| TPC-B, synchronous_commit=off (tps) | 3955 | 4059 | 0.97 | 3686 | 3930 | 0.94 |
| redis SET (req/s) | 85470 | 85470 | 1.00 | 91743 | 87719 | 1.05 |
| redis GET (req/s) | 84746 | 84034 | 1.01 | 89686 | 89686 | 1.00 |
| postgres initdb + start (s) | 3.20 | 2.91 | 1.10 | 3.66 | 3.64 | 1.01 |
| node -e 0 (s) | 0.14 | 0.15 | 0.93 | 0.25 | 0.25 | 1.00 |
| python -c pass (s) | 0.05 | 0.05 | 1.00 | 0.08 | 0.09 | 0.89 |
| python: sqlite + sha256 (s) | 0.42 | 0.38 | 1.11 | 0.47 | 0.46 | 1.02 |
| java -version (s) | 0.20 | 0.18 | 1.11 | 0.25 | 0.24 | 1.04 |
| javac of Check.java (s) | 1.67 | 1.58 | 1.06 | 1.06 | 1.04 | 1.02 |
| Check threads (s) | 0.54 | 0.53 | 1.02 | 0.54 | 0.54 | 1.00 |
| jshell (s) | 2.83 | 2.80 | 1.01 | 1.97 | 1.91 | 1.03 |
| CPU loop (s) | 6.98 | 6.67 | 1.05 | 7.15 | 7.47 | 0.96 |

- **Read.** No row moves consistently in one direction. The largest changes, native initdb and python work +10 to 11 % and rewrite-fxsave pgbench -S -9 %, go the other way in the other mode. They are as large as the CPU loop's own drift between two runs on the same runner (+5 %, -4 %).
- **What the tripwire does.** It is an instrumentation callback, run on each return from the kernel into the stub process. Its cost per return is a few instructions, below what this run can resolve.
- **Java with the tripwire off** in this run: javac of Check.java 2.0x / 1.3x, threads 1.6x / 1.6x, jshell 1.8x / 1.2x, java -version 2.2x / 3.0x of Linux runsc (native / rewrite-fxsave, Linux runsc on an AMD EPYC 9V74).
- **Java as released** in this run: 2.1x / 1.3x, 1.6x / 1.6x, 1.8x / 1.3x, 2.5x / 3.1x. This is a second official measurement within the limit.
- **Native TPC-B.** Here it is 33 % of Linux runsc, against 22 % in 2y. The 3 % in run 46493300241 was that run's noisy durable writes, not a regression.

## CI on the change

All on `47cc61425` (the ADR 0031 code; later commits change docs and the measurement harness only):

| workflow | run | result |
|---|---|---|
| windows-platform (three legs) | [46491560913](https://github.com/lhns/gvisor-windows/actions/runs/46491560913) | success |
| windows-sentry-guests (three legs) | [46491571888](https://github.com/lhns/gvisor-windows/actions/runs/46491571888) | success |
| windows-runsc (three legs) | [46491579098](https://github.com/lhns/gvisor-windows/actions/runs/46491579098) | success |
| podman-windows, native, rewrite, rewrite-fxsave, Java check | [46491592553](https://github.com/lhns/gvisor-windows/actions/runs/46491592553) | success |
| windows-profile, javaprof and appspeed | [46493300241](https://github.com/lhns/gvisor-windows/actions/runs/46493300241) on `59de29a16` | javaprof success; appspeed table written for the three modes; the run is marked failed because its three `WINSTUB_TRIPWIRE=0` runs failed (harness, above) |
| windows-profile, appspeed tripwire A/B | [46502353954](https://github.com/lhns/gvisor-windows/actions/runs/46502353954) on `eab67893c` | success |

- Defender let the stub processes map executable views of the memory file on the CI runners (podman-windows, all modes). The dev VM was not tried.
- Cancelled: [46490675073](https://github.com/lhns/gvisor-windows/actions/runs/46490675073), an appspeed run of the 64 KiB state. windows-profile cancels a running run of the same branch, and the final run had priority.

## Open

- The dev VM (rewrite-fxsave, no FSGSBASE, no XSAVE) has not run Java since the change.
- The ADR 0030 limitation stays: a raw `syscall` in writable and executable memory runs unpatched. With the tripwire now on by default, it ends the address space instead of going unnoticed.
