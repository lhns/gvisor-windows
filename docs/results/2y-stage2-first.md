# 2y: Stage 2, first speed measurement against Linux runsc

Verdict: against Linux runsc, pgbench -S and synchronous_commit=off meet the provisional thresholds in all three modes (at least 200 % of runsc), the container fsync is about 2x a Windows flush, TPC-B with commit syncs is 22 %, and Java is 10 to 114 times slower.

Node: `ops-stage2-first-measure`. Branch `stage2-measure`, no change to the Sentry or the platform: workflow, scripts and table only.

## Setup

- Run [46282322727](https://github.com/lhns/gvisor-windows/actions/runs/46282322727), `windows-profile` with `jobs=appspeed`, on `8724907f6` (origin/windows 40ca52550 plus this measurement). An earlier run (46282244492) was cancelled after one minute to lengthen the Java timeouts.
- Windows runner: AMD EPYC 9V45, 4 logical CPUs. Linux runner (runsc and native, one runner): Intel Xeon Platinum 8370C @ 2.80 GHz, 4 CPUs. Different CPUs: the CPU loop (python, 80M iterations of `s += i*i%7`, same script and image on every column) took 6.5 s (native), 7.6 s (rewrite), 7.2 s (rewrite-fxsave) on Windows and 11.8 s on Linux runsc and 11.7 s on Linux native, so the Windows CPU is the faster one here and the CPU-loop ratio sits below 1.
- Method as 1z: median of three, each in a fresh container, images pulled before timing. New here: the CPU loop; the Windows flush; `dd bs=8k count=200 oflag=dsync` on the volume; the Java steps of `java-check.sh` (`javac Check.java`, `Check threads`, `Check gc 30` with `-Xmx64m`, `jshell -q`; 400 s kill timeout, up from 180 s because results 2x saw javac at 91 s and jshell at 146 s in native mode); the table against Linux runsc with the CPU-loop ratio beside each factor.
- The v0.3.0 column is not in the table: its run (`default` mode, v0.3.0 runsc) did not finish its Java step and was cut by the 5400 s step limit after about 90 minutes, so only its postgres and fsync lines exist (`speed-v030.partial`: TPC-B 320, 308, 146 tps; `fdatasync` 257, 229, 248 ops/s). The other three modes ran after it and completed.

## Against Linux native

| workload (median of 3) | Windows native (AMD EPYC 9V45, 4 logical CPUs) | Windows rewrite (AMD EPYC 9V45, 4 logical CPUs) | Windows rewrite-fxsave (AMD EPYC 9V45, 4 logical CPUs) | Linux runsc (systrap) (Intel(R) Xeon(R) Platinum 8370C CPU @ 2.80GHz) | Linux native (Intel(R) Xeon(R) Platinum 8370C CPU @ 2.80GHz) |
|---|---|---|---|---|---|
| postgres: container start to pg_isready, host wall (s) | 4.54 (4.6x, cpu 0.6x) | 5.47 (5.6x, cpu 0.6x) | 9.98 (10.2x, cpu 0.6x) | 2.34 (2.4x, cpu 1.0x) | 0.98 |
| postgres: initdb + start until pg_isready (s) | 3.18 (5.8x, cpu 0.6x) | 3.95 (7.2x, cpu 0.6x) | 3.76 (6.8x, cpu 0.6x) | 1.84 (3.3x, cpu 1.0x) | 0.55 |
| postgres: pgbench -i -s 5 (s) | 3.09 (6.4x, cpu 0.6x) | 3.26 (6.8x, cpu 0.6x) | 3.36 (7.0x, cpu 0.6x) | 0.91 (1.9x, cpu 1.0x) | 0.48 |
| postgres: pgbench -S -c 4 -T 20, read-only (tps) | 33748 (1.5x, cpu 0.6x) | 29900 (1.6x, cpu 0.6x) | 29031 (1.7x, cpu 0.6x) | 11357 (4.3x, cpu 1.0x) | 49033 |
| postgres: pgbench -c 4 -T 20, TPC-B (tps) | 365 (15.6x, cpu 0.6x) | 371 (15.3x, cpu 0.6x) | 351 (16.2x, cpu 0.6x) | 1630 (3.5x, cpu 1.0x) | 5681 |
| postgres: TPC-B, synchronous_commit=off (tps) | 4347 (1.6x, cpu 0.6x) | 3826 (1.9x, cpu 0.6x) | 3703 (1.9x, cpu 0.6x) | 1847 (3.8x, cpu 1.0x) | 7082 |
| postgres: pg_test_fsync fdatasync (ops/s) | 275 (57.7x, cpu 0.6x) | 282 (56.1x, cpu 0.6x) | 280 (56.6x, cpu 0.6x) | 10043 (1.6x, cpu 1.0x) | 15855 |
| postgres: pg_test_fsync fsync (ops/s) | 275 (51.7x, cpu 0.6x) | 279 (51.0x, cpu 0.6x) | 277 (51.3x, cpu 0.6x) | 8878 (1.6x, cpu 1.0x) | 14224 |
| postgres: whole `run` on the host, start to exit (s) | 103.04 (1.1x, cpu 0.6x) | 104.30 (1.1x, cpu 0.6x) | 104.76 (1.1x, cpu 0.6x) | 96.06 (1.0x, cpu 1.0x) | 93.80 |
| java -version (s) | 0.87 (29.0x, cpu 0.6x) | 2.02 (67.3x, cpu 0.6x) | 2.11 (70.3x, cpu 0.6x) | 0.08 (2.7x, cpu 1.0x) | 0.03 |
| javac of the test program (s) | 82.22 (139.4x, cpu 0.6x) | 28.23 (47.8x, cpu 0.6x) | 30.03 (50.9x, cpu 0.6x) | 0.81 (1.4x, cpu 1.0x) | 0.59 |
| java: 8 threads LongStream + 2M HashMap ops (s) | 11.49 (47.9x, cpu 0.6x) | 12.55 (52.3x, cpu 0.6x) | 4.17 (17.4x, cpu 0.6x) | 0.44 (1.8x, cpu 1.0x) | 0.24 |
| node -e 0 (s) | 0.16 (5.3x, cpu 0.6x) | 0.27 (9.0x, cpu 0.6x) | 0.26 (8.7x, cpu 0.6x) | 0.07 (2.3x, cpu 1.0x) | 0.03 |
| node: 1e8-iteration loop (s) | 0.68 (0.8x, cpu 0.6x) | 1.10 (1.3x, cpu 0.6x) | 1.02 (1.2x, cpu 0.6x) | 1.07 (1.3x, cpu 1.0x) | 0.82 |
| python -c pass (s) | 0.05 (2.5x, cpu 0.6x) | 0.09 (4.5x, cpu 0.6x) | 0.09 (4.5x, cpu 0.6x) | 0.04 (2.0x, cpu 1.0x) | 0.02 |
| python: sqlite 200k rows + sha256 10 MB (s) | 0.58 (2.1x, cpu 0.6x) | 0.53 (1.9x, cpu 0.6x) | 0.48 (1.7x, cpu 0.6x) | 0.35 (1.2x, cpu 1.0x) | 0.28 |
| redis-benchmark SET (req/s) | 89286 (1.6x, cpu 0.6x) | 85837 (1.7x, cpu 0.6x) | 92166 (1.6x, cpu 0.6x) | 23810 (6.1x, cpu 1.0x) | 144928 |
| redis-benchmark GET (req/s) | 87719 (1.7x, cpu 0.6x) | 83333 (1.7x, cpu 0.6x) | 95694 (1.5x, cpu 0.6x) | 23502 (6.2x, cpu 1.0x) | 144928 |
| javac of Check.java (s) | 107.46 (162.8x, cpu 0.6x) | 36.94 (56.0x, cpu 0.6x) | 55.63 (84.3x, cpu 0.6x) | 0.94 (1.4x, cpu 1.0x) | 0.66 |
| java: Check threads, 8 threads (s) | 13.72 (41.6x, cpu 0.6x) | 6.99 (21.2x, cpu 0.6x) | 6.84 (20.7x, cpu 0.6x) | 0.42 (1.3x, cpu 1.0x) | 0.33 |
| java: Check gc 30 (30 s of GC pressure, wall s) | 36.96 (1.2x, cpu 0.6x) | 33.68 (1.1x, cpu 0.6x) | 33.91 (1.1x, cpu 0.6x) | 30.23 (1.0x, cpu 1.0x) | 30.10 |
| jshell -q, one println (s) | 169.51 (142.4x, cpu 0.6x) | 93.41 (78.5x, cpu 0.6x) | 84.04 (70.6x, cpu 0.6x) | 1.71 (1.4x, cpu 1.0x) | 1.19 |
| CPU loop: python, 80M iterations (s) | 6.53 (0.6x) | 7.56 (0.6x) | 7.17 (0.6x) | 11.82 (1.0x) | 11.66 |

The factor in brackets is how many times slower than Linux native (rates: native over the value); `cpu` is the CPU-loop time of the column over Linux native's, so the part of the factor that is just the CPU.

Runner CPUs: linux: Intel(R) Xeon(R) Platinum 8370C CPU @ 2.80GHz; windows: AMD EPYC 9V45, 4 logical CPUs

## Windows against Linux runsc (the Stage 2 reference)

| workload (median of 3) | Linux runsc | Windows native | Windows rewrite | Windows rewrite-fxsave |
|---|---|---|---|---|
| postgres: container start to pg_isready, host wall (s) | 2.34 | 1.9x (cpu 0.55x, norm 3.5x) | 2.3x (cpu 0.64x, norm 3.7x) | 4.3x (cpu 0.61x, norm 7.0x) |
| postgres: initdb + start until pg_isready (s) | 1.84 | 1.7x (cpu 0.55x, norm 3.1x) | 2.1x (cpu 0.64x, norm 3.4x) | 2.0x (cpu 0.61x, norm 3.4x) |
| postgres: pgbench -i -s 5 (s) | 0.91 | 3.4x (cpu 0.55x, norm 6.1x) | 3.6x (cpu 0.64x, norm 5.6x) | 3.7x (cpu 0.61x, norm 6.1x) |
| postgres: pgbench -S -c 4 -T 20, read-only (tps) | 11357 | 297% (cpu 0.55x, norm 164%) | 263% (cpu 0.64x, norm 168%) | 256% (cpu 0.61x, norm 155%) |
| postgres: pgbench -c 4 -T 20, TPC-B (tps) | 1630 | 22% (cpu 0.55x, norm 12%) | 23% (cpu 0.64x, norm 15%) | 22% (cpu 0.61x, norm 13%) |
| postgres: TPC-B, synchronous_commit=off (tps) | 1847 | 235% (cpu 0.55x, norm 130%) | 207% (cpu 0.64x, norm 132%) | 200% (cpu 0.61x, norm 122%) |
| postgres: pg_test_fsync fdatasync (ops/s) | 10043 | 3% (cpu 0.55x, norm 2%) | 3% (cpu 0.64x, norm 2%) | 3% (cpu 0.61x, norm 2%) |
| postgres: pg_test_fsync fsync (ops/s) | 8878 | 3% (cpu 0.55x, norm 2%) | 3% (cpu 0.64x, norm 2%) | 3% (cpu 0.61x, norm 2%) |
| postgres: whole `run` on the host, start to exit (s) | 96.06 | 1.1x (cpu 0.55x, norm 1.9x) | 1.1x (cpu 0.64x, norm 1.7x) | 1.1x (cpu 0.61x, norm 1.8x) |
| java -version (s) | 0.08 | 10.9x (cpu 0.55x, norm 19.7x) | 25.2x (cpu 0.64x, norm 39.5x) | 26.4x (cpu 0.61x, norm 43.5x) |
| javac of the test program (s) | 0.81 | 101.5x (cpu 0.55x, norm 183.7x) | 34.9x (cpu 0.64x, norm 54.5x) | 37.1x (cpu 0.61x, norm 61.1x) |
| java: 8 threads LongStream + 2M HashMap ops (s) | 0.44 | 26.1x (cpu 0.55x, norm 47.3x) | 28.5x (cpu 0.64x, norm 44.6x) | 9.5x (cpu 0.61x, norm 15.6x) |
| node -e 0 (s) | 0.07 | 2.3x (cpu 0.55x, norm 4.1x) | 3.9x (cpu 0.64x, norm 6.0x) | 3.7x (cpu 0.61x, norm 6.1x) |
| node: 1e8-iteration loop (s) | 1.07 | 0.6x (cpu 0.55x, norm 1.2x) | 1.0x (cpu 0.64x, norm 1.6x) | 1.0x (cpu 0.61x, norm 1.6x) |
| python -c pass (s) | 0.04 | 1.2x (cpu 0.55x, norm 2.3x) | 2.2x (cpu 0.64x, norm 3.5x) | 2.2x (cpu 0.61x, norm 3.7x) |
| python: sqlite 200k rows + sha256 10 MB (s) | 0.35 | 1.7x (cpu 0.55x, norm 3.0x) | 1.5x (cpu 0.64x, norm 2.4x) | 1.4x (cpu 0.61x, norm 2.3x) |
| redis-benchmark SET (req/s) | 23810 | 375% (cpu 0.55x, norm 207%) | 361% (cpu 0.64x, norm 231%) | 387% (cpu 0.61x, norm 235%) |
| redis-benchmark GET (req/s) | 23502 | 373% (cpu 0.55x, norm 206%) | 355% (cpu 0.64x, norm 227%) | 407% (cpu 0.61x, norm 247%) |
| javac of Check.java (s) | 0.94 | 114.3x (cpu 0.55x, norm 206.9x) | 39.3x (cpu 0.64x, norm 61.4x) | 59.2x (cpu 0.61x, norm 97.6x) |
| java: Check threads, 8 threads (s) | 0.42 | 32.7x (cpu 0.55x, norm 59.1x) | 16.6x (cpu 0.64x, norm 26.0x) | 16.3x (cpu 0.61x, norm 26.8x) |
| java: Check gc 30 (30 s of GC pressure, wall s) | 30.23 | 1.2x (cpu 0.55x, norm 2.2x) | 1.1x (cpu 0.64x, norm 1.7x) | 1.1x (cpu 0.61x, norm 1.8x) |
| jshell -q, one println (s) | 1.71 | 99.1x (cpu 0.55x, norm 179.4x) | 54.6x (cpu 0.64x, norm 85.4x) | 49.1x (cpu 0.61x, norm 81.0x) |
| CPU loop: python, 80M iterations (s) | 11.82 | 6.5 s = 0.55x | 7.6 s = 0.64x | 7.2 s = 0.61x |
| jshell runs with 'Failed remote launch' | 0 of 3 runs | 0 of 3 runs | 0 of 3 runs | 0 of 3 runs |

Rate rows are the column's value as % of Linux runsc (`norm` multiplies by the CPU ratio); time rows are the factor over runsc (`norm` divides by it). `cpu` is the CPU-loop time ratio: above 1 the Windows CPU is slower.

## Durable-write ratios as the table script prints them (medians)

| column | Windows flush 8 KiB (ms) | container fdatasync (ms) | container fsync (ms) | dd 8k oflag=dsync (ms/op) | fdatasync / flush | fsync / flush | dd / flush |
|---|---|---|---|---|---|---|---|
| Windows native | 1.876 | 3.642 | 3.635 | 6.250 | 1.9x | 1.9x | 3.3x |
| Windows rewrite | 1.810 | 3.541 | 3.588 | 5.350 | 2.0x | 2.0x | 3.0x |
| Windows rewrite-fxsave | 3.021 | 3.571 | 3.607 | 6.400 | 1.2x | 1.2x | 2.1x |
| Linux runsc (systrap) | n/a | 0.100 | 0.113 | 0.350 | n/a | n/a | n/a |
| Linux native | n/a | 0.063 | 0.070 | 0.250 | n/a | n/a | n/a |

Windows and Linux ran on different runners (CPU model in each header), so factors are rough.


## Durable writes

The Windows flush is 200 x (write 8 KiB at offset 0, `FileStream.Flush($true)`) in `C:\ci\stdpps-<mode>\storage`, the directory bound as the engine's `/var/lib/containers`, where the postgres volume lives (the same disk). Ms per op, three runs per column:

| column | Windows flush runs (ms) | median | container fdatasync | container fsync | dd oflag=dsync |
|---|---|---|---|---|---|
| native | 1.876, 56.371, 1.104 | 1.876 | 3.64 | 3.64 | 6.25 |
| rewrite | 1.810, 1.698, 61.364 | 1.810 | 3.54 | 3.59 | 5.35 |
| rewrite-fxsave | 1.796, 69.732, 3.021 | 3.021 | 3.57 | 3.61 | 6.40 |

The flush is bimodal: 1.1 to 3.0 ms normally and 56 to 70 ms in one of the three runs of every column, so the median ratio (fdatasync / flush 1.9x, 2.0x, 1.2x) depends on which run was slow (rewrite-fxsave's median is its 3.0 ms third run). With the best flush of each column the ratio is 3.3x, 2.1x, 2.0x for fdatasync and 3.3x, 2.1x, 2.0x for fsync (dd 5.7x, 3.1x, 3.6x). The container sync costs about 3.6 ms in every mode and every run; Linux runsc is 0.10 ms (fdatasync) on its runner, native Linux 0.06 ms. So a durable write in the container is about 2 to 3 plain Windows flushes, and about 36 times Linux runsc's. The cause of the slow flush runs is not investigated (the engine and its flushes were idle at that moment as far as the script knows).

## Failures and oddities

- v0.3.0 column cut at the step limit (above): its Java step hung or ran very long; the job still succeeded.
- The `postgres whole run` row (96 to 105 s) is the whole script including three 20 s pgbench runs; read it only as a sanity check.
- Container start to pg_isready in rewrite-fxsave: 9.98, 10.65, 5.40 s (median 9.98 s), the other modes 4.5 to 5.5 s; the first two runs were slow, not explained.
- Java in native mode is the slowest: javac 82 s (small class), 107 s (Check.java); jshell 126 to 274 s (median 170 s, close to results 2x's 146 s). In rewrite modes javac is 28 to 55 s and jshell 46 to 143 s. All runs gave a result (no `fail`, no "Failed remote launch").
- The Linux runsc column comes from a slower CPU than Windows, so raw ratios flatter Windows on CPU-bound rows; read the `norm` figures.

## Against the provisional thresholds

Windows value against Linux runsc (systrap), both in this run. "norm" divides the CPU-loop ratio out; the Windows CPU is faster than the Linux runner's here (loop 0.55 to 0.64 of runsc's time), so norm figures are less favourable than raw.

| measure | native | rewrite | rewrite-fxsave | threshold | verdict |
|---|---|---|---|---|---|
| pgbench -S, % of Linux runsc | 297% (norm 164%) | 263% (norm 168%) | 256% (norm 155%) | native >= 50%, rewrite modes >= 33% | met, all three, raw and norm |
| TPC-B with synchronous_commit=off, % of Linux runsc | 235% (norm 130%) | 207% (norm 132%) | 200% (norm 122%) | native >= 50%, rewrite modes >= 33% | met, all three, raw and norm |
| container fsync / Windows flush (median) | 1.9x | 2.0x | 1.2x | <= 2x | met in all three at the median (1.96x for rewrite); not robust: with the best of the three flush runs it is 3.3x, 2.1x, 2.0x (fdatasync, same ratios), see the durable-write section |
| java -version, factor over runsc | 10.9x (norm 19.7x) | 25.2x (norm 39.5x) | 26.4x (norm 43.5x) | owner to set | to set |
| javac (small class B / Check.java) | 101.5x / 114.3x | 34.9x / 39.3x | 37.1x / 59.2x | owner to set | to set |
| test program (8 threads LongStream + HashMap / Check threads) | 26.1x / 32.7x | 28.5x / 16.6x | 9.5x / 16.3x | owner to set | to set |
| postgres container start to pg_isready (host wall) | 1.9x (norm 3.5x) | 2.3x (norm 3.7x) | 4.3x (norm 7.0x) | owner to set | to set |

Also measured, no threshold given: TPC-B with the commit sync is 22 to 23% of runsc (pg_test_fsync 3%); jshell 99x, 55x, 49x (no "Failed remote launch" in any run); the 30 s GC run 1.1 to 1.2x; node start 2.3 to 3.9x; python start 1.2 to 2.2x.

## Thresholds, fixed by the owner (2026-11-30)

Judged on the raw factor against Linux runsc on the same run; the norm figure stays printed beside it.

| measure | fixed threshold | now |
|---|---|---|
| pgbench -S and synchronous_commit=off | native >= 50 %, rewrite modes >= 33 % of Linux runsc | met in all three |
| one container fsync | <= 2x a Windows flush on the same disk (CI and dev VM) | met at the median in CI; re-measure with the corrected flush path (below) and on the dev VM |
| java -version, javac, jshell, test program | <= 10x Linux runsc, every mode | not met (10.9x to 114x; jshell 49x to 99x); needs a new mechanism, so numbers and an ADR draft come first |
| postgres container start to pg_isready | <= 3x Linux runsc | met in native (1.9x) and rewrite (2.3x); not met in rewrite-fxsave (4.3x) |

The Windows flush in this run wrote `storage<form feed>lush-test.tmp` in the engine's work folder instead of `storage\flush-test.tmp` (a form feed byte had replaced `\f` in `apps-run.ps1`, fixed in 65428573b). It is the same disk, so the numbers stand, but the next run measures the intended folder.
