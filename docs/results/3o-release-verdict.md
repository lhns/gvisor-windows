# 3o: Postgres and Java on podman-portable, final verdict for the next release

Verdict: on the final build (gvisor-windows 4fc00e2f4, pinned in podman-portable 65d0660), Java, postgres and nginx run correctly in all three modes in CI and on the dev VM, and every gated speed row passes in every mode (0 FAIL); the first postgres start right after an image pull is reported, not gated (owner decision), and was within 3x in this run too.

## Correctness

CI, podman-portable ci run 47012777926 (native, rewrite, rewrite-fxsave, plus the Linux jobs) and gvisor-windows podman-windows run 47012750556 (3 modes): the app check passes in every mode. It runs `java -version`, javac, jshell, a multithreaded program and a 30 s GC-pressure run; postgres:16 with its data in a volume, `pgbench -i -s 5` and a pgbench run, a container restart and an engine restart with the data kept, and `SELECT 1` through the published port; nginx answering 200 through the published port. Java and postgres failures fail that CI.

The `freastrcmp` cause is in results 3a, its guest test runs in windows-sentry-guests, the fix in results 3c.

Dev VM (rewrite-fxsave; CPU without FSGSBASE and XSAVE), exe podman-portable-dev-65d0660b, on 2026-12-03:

| step | result |
|---|---|
| java -version, javac, hello, threads, 30 s GC, jshell | exit 0 each; 96 s in all |
| postgres ready | 129 s |
| pgbench -i, read-write, read-only | 32 s, 33 s, 25 s |
| SELECT 1 through the port (before, after container restart, after engine restart) | 0 s each |
| container restart | ready 67 s, 500000 rows kept |
| engine restart | 16 s, postgres ready 63 s, data kept |
| nginx 200 through the port | 13 s; 8 s after a restart |
| Defender detections | none |
| engine working set | 567 MB |

## Speed

CI, gvisor-windows windows-profile run 47012754600 (appspeed and pgstart), median of 3, raw factor against gVisor on Linux (runsc systrap) of the same run, `tools/windows/bench/stage2-check.py`: 0 FAIL. Windows ran on an AMD EPYC 7763 (4 CPUs), Linux on an Intel Xeon Platinum 8573C; the CPU-loop ratio (Windows over Linux) was 1.26x native, 1.45x rewrite, 1.49x rewrite-fxsave.

| measure | native | rewrite | rewrite-fxsave | limit |
|---|---|---|---|---|
| pgbench -S, % of runsc | 72% | 59% | 59% | >= 50% native, >= 33% rewrite modes |
| TPC-B synchronous_commit=off, % of runsc | 74% | 68% | 67% | same |
| one container fsync / Windows flush | 0.42x | 1.03x | 1.00x | <= 2x |
| one container fdatasync / Windows flush | 0.52x | 0.54x | 0.52x | <= 2x |
| java -version, x runsc | 3.67x | 4.67x | 5.11x | <= 10x |
| javac (Check.java / test program), x runsc | 2.82x / 2.40x | 1.83x / 1.81x | 1.88x / 1.86x | <= 10x |
| jshell, x runsc | 2.64x | 1.84x | 1.85x | <= 10x |
| test programs (threads / LongStream), x runsc | 1.91x / 2.37x | 1.96x / 3.32x | 1.80x / 3.71x | <= 10x |
| postgres time-to-ready, steady, x runsc | 2.55x | 2.68x | 2.68x | <= 3x |
| postgres time-to-ready, first start after the pull (reported) | 2.44x | 2.84x | 2.90x | not gated |

Dev VM durable write (`vm-fsync.ps1`, five rounds of `pg_test_fsync -s 2` on a volume, each between two Windows flush sets): fdatasync 0.91x and fsync 0.87x a plain Windows flush, median of 5 (rounds 0.72-2.51x and 0.60-2.21x; this disk is noisy). Before the fsync work: 2.26x and 2.12x (results 3d, 3f).

## What got it here

Results 3a/3c (Java), 3b/3f (durable writes, parked handles; ADR 0032, 0036), 3e (control-pipe hang), 3h (idle memory, ADR 0033), 3i (text cache deltas, ADR 0034), 3j (symlink owner, piped stdin), 3l (`call/jmp *%fs:`), 3n (OpenSSL tables in `.text`, ADR 0042), the DNS fix for hosts without IPv6, and in podman-portable the socket-only engine API (ADR 0013) and short handles on the share (ADR 0014).

## Owner decisions behind the limits

Limits fixed on 2026-11-30 (results 2y); every row judged on the raw factor (2026-12-01, results 3d); the first postgres start after a pull reported but not gated (2026-12-02), because its extra time is Windows still writing the pulled image to disk and it is bimodal (5-6 s or 9-12 s) with or without the engine's changes.

## Open

Out of this release, on their branches: resource limits (ADR 0038), the lockdown token for stub processes (ADR 0040), isolation parity with Podman 6.2 (ADR 0039, 0041), stub creation with the guest range reserved (ADR 0035). Defender on machines without an exception is its own goal (node platform-stub-blocked-by-defender).
