# 1z: app speed table, five real workloads against Linux, and the v0.3.0 column

Verdict: through a Podman engine, postgres on Windows is 10 to 13 times slower than native Linux for reads and 34 to 38 times for commits (fsync), node and python start 8 to 22 times slower, redis 3.6 to 3.9 times, java does not run, and v0.3.0 is no different (cross-runner ratios are rough).


Java here predates ADR 0029 and ADR 0030 (run 46265850074 was on c5670fd19): with both, Java gives the Linux output in all three modes; times in results 2x.
Node: `ops-app-speed-table`. Branch `app-speed`, no change to the Sentry or the platform: scripts and workflow jobs only.

## 1. Table

Job `appspeed` of `windows-profile` (`gh workflow run windows-profile.yml --ref <branch> -f jobs=appspeed`), run 46265850074. Five images, fully qualified, pulled before timing (pull time is not in the table), each workload three times in a fresh container, median shown; a command that failed prints `fail`.

- **Windows**: the Podman 6.2.0 engine in `runsc.exe` (erofs root, `--overlay2=root:memory`, standard user) in native, rewrite and rewrite-fxsave mode, and the **v0.3.0** release asset `runsc-windows-amd64.exe` with `WINSTUB_FSMODE` unset, which is what podman-portable does (the platform picks native where the CPU has FSGSBASE, `platform_windows.go`), all four one after the other on one runner (`tools/windows/podman/apps-run.ps1`).
- **Linux runsc** (this branch's runsc, systrap, same flags, started through docker) and **Linux native** (`podman system service` on the host) on another runner (`tools/windows/bench/apps-driver.sh`).
- Workloads (`tools/windows/bench/apps/*.sh`, timed inside the container with `/proc/uptime`, 0.01 s): `postgres:16` with its data in a volume (initdb and start until `pg_isready`, `pgbench -i -s 5`, then `-c 4 -T 20` three ways: `-S`, TPC-B, TPC-B after `ALTER SYSTEM SET synchronous_commit=off`, and `pg_test_fsync -s 2`); `eclipse-temurin:21-jdk` (`java -version`, `javac` of a small program, running it: 8 threads summing `LongStream` ranges of 20M and 2M `HashMap` operations); `node:22-alpine` (`node -e 0`, a 1e8-iteration loop); `python:3.12-slim` (`python -c pass`, sqlite insert of 200k rows and sha256 of 10 MB); `redis:7` (`redis-benchmark -q -n 20000 -t set,get` inside the container). "Container start to `pg_isready`" is the host's wall time of a `run` that does initdb, starts postgres, waits for `pg_isready` and stops it (container create and teardown included). Each external command ran under `timeout -s KILL 180`.

| workload (median of 3) | Windows v0.3.0 (AMD EPYC 7763) | Windows native (same) | Windows rewrite (same) | Windows rewrite-fxsave (same) | Linux runsc, systrap (Intel Xeon 6975P-C) | Linux native (same) |
|---|---|---|---|---|---|---|
| postgres: container start to pg_isready, host wall (s) | 7.00 (8.5x) | 6.86 (8.4x) | 8.86 (10.8x) | 8.39 (10.2x) | 1.72 (2.1x) | 0.82 |
| postgres: initdb + start until pg_isready (s) | 4.98 (11.3x) | 4.62 (10.5x) | 5.60 (12.7x) | 5.53 (12.6x) | 1.32 (3.0x) | 0.44 |
| postgres: pgbench -i -s 5 (s) | 5.44 (15.1x) | 4.87 (13.5x) | 4.80 (13.3x) | 4.84 (13.4x) | 0.62 (1.7x) | 0.36 |
| postgres: pgbench -S -c 4 -T 20, read-only (tps) | 10724 (10.4x) | 10663 (10.5x) | 8741 (12.8x) | 8632 (13.0x) | 20934 (5.3x) | 111883 |
| postgres: pgbench -c 4 -T 20, TPC-B (tps) | 305 (38.1x) | 339 (34.3x) | 336 (34.6x) | 334 (34.8x) | 2387 (4.9x) | 11617 |
| postgres: TPC-B, synchronous_commit=off (tps) | 1595 (9.6x) | 1374 (11.2x) | 1429 (10.8x) | 1416 (10.9x) | 3086 (5.0x) | 15385 |
| postgres: pg_test_fsync fdatasync (ops/s) | 228 (127.8x) | 251 (116.4x) | 253 (115.4x) | 260 (112.4x) | 15063 (1.9x) | 29165 |
| postgres: pg_test_fsync fsync (ops/s) | 241 (110.4x) | 255 (104.1x) | 259 (102.4x) | 253 (104.9x) | 14209 (1.9x) | 26549 |
| java -version (s) | 2.18 (72.7x) | 5.97 (199.0x) | fail | fail | 0.07 (2.3x) | 0.03 |
| javac of the test program (s) | fail | fail | fail | fail | 0.62 (1.4x) | 0.43 |
| java: 8 threads LongStream + 2M HashMap ops (s) | fail | fail | fail | fail | 0.32 (1.6x) | 0.20 |
| node -e 0 (s) | 0.22 (11.0x) | 0.23 (11.5x) | 0.44 (22.0x) | 0.45 (22.5x) | 0.06 (3.0x) | 0.02 |
| node: 1e8-iteration loop (s) | 1.35 (2.4x) | 1.34 (2.4x) | 2.04 (3.6x) | 2.04 (3.6x) | 0.75 (1.3x) | 0.57 |
| python -c pass (s) | 0.09 (9.0x) | 0.08 (8.0x) | 0.12 (12.0x) | 0.12 (12.0x) | 0.03 (3.0x) | 0.01 |
| python: sqlite 200k rows + sha256 10 MB (s) | 0.70 (3.7x) | 0.69 (3.6x) | 0.83 (4.4x) | 0.80 (4.2x) | 0.25 (1.3x) | 0.19 |
| redis-benchmark SET (req/s) | 46729 (3.7x) | 46620 (3.7x) | 47393 (3.6x) | 47962 (3.6x) | 31646 (5.4x) | 170940 |
| redis-benchmark GET (req/s) | 44843 (3.8x) | 43764 (3.9x) | 47170 (3.6x) | 44643 (3.8x) | 31299 (5.5x) | 170940 |

The factor in brackets is how many times slower than Linux native (for rates, native over the value). **Windows against Linux is rough**: different runners and CPUs, and the table has no awk CPU loop as 1w did; the nearest thing to the CPU normalisation is the node 1e8 loop, 1.34 s on the Windows runner against 0.57 s on Linux native (2.4 times), so about that much of every Windows ratio is the CPU, and the 8-to-13 times of the start-up rows and the 100-odd times of fsync are far beyond it. The four Windows columns share one runner, the two Linux columns another, so mode-to-mode and runsc-to-native comparisons are sound. Run 46251353669 (another runner pair, Windows AMD EPYC 9V74, Linux AMD EPYC 9V45) gave the same picture for the rewrite modes (TPC-B 305 and 354 tps, `fdatasync` 199 and 225 ops/s, node start 0.35 and 0.32 s, `java` failing the same way); its native and v0.3.0 columns did not complete (below).

First runs are slower than the medians: in every Windows mode the first of the three runs of a workload took far longer than the next two (node start 1.8 to 2.1 s then 0.21 to 0.23 s; postgres start 9.6 to 11.9 s of the container-start wall then 4.9 to 6.1 s; `java -version` natively 5.9 s then 6.0 and 6.7 s). The table shows the medians, so it is the warm number.

## 2. Before and after (v0.3.0 against this branch's native mode)

Both columns ran in native mode on this runner (v0.3.0 with the mode unset; that the runner's CPU has FSGSBASE, so unset means native, is inferred from the platform code, not printed by the run). Postgres start 4.98 s against 4.62 s, `pgbench -i` 5.44 against 4.87, TPC-B 305 against 339 tps (v0.3.0 had one outlier of 57 tps in its three runs), read-only 10,724 against 10,663, node start 0.22 against 0.23, python start 0.09 against 0.08, redis within 4 %. The only large difference is `java -version` (2.18 s against 5.97 s, samples 2.12, 5.99, 2.18 against 5.94, 5.97, 6.67), which is three samples each and not explained here. **Effect on these workloads: not measurable.** The pinned-slot and one-pass-sweep work (ADRs 0026, 0027) addresses the engine's memory and patching, which these app runs, on a warm engine, do not show.

## 3. Top three costs

1. **Durable writes.** `pg_test_fsync` reaches 228 to 260 `fdatasync` ops per second on Windows (4 ms each) against 29,165 on Linux native and 15,063 on Linux runsc, and the same engine's TPC-B run follows it: 305 to 339 tps with the commit sync, 1,374 to 1,595 with `synchronous_commit=off` (4.1 to 5.2 times as fast), against 11,617 and 15,385 on Linux native. With the sync off the Windows ratio falls from 34 to 38 times to 9.6 to 11.2 times. Linux runsc loses 1.9 times on `fdatasync` and 4.9 times on TPC-B, so the sync path on the Windows host is the biggest single item measured here. Which host call the Sentry maps `fdatasync` to is not measured in this run.
2. **Starting processes.** Postgres until `pg_isready` takes 4.6 to 5.6 s against 0.44 s (10.5 to 12.7 times; Linux runsc 3.0 times), `node -e 0` 0.22 to 0.45 s (11 to 22 times), `python -c pass` 8 to 12 times, the rewrite modes adding about 0.2 s to node start (0.44 against 0.23 s) and 0.04 s to python start. This is the fork+exec and exec-time patching cost 1w measured (8 to 17 times for 1000 `/bin/true`), here on programs that load many libraries; `pgbench -i` (13 to 15 times, a bulk load through many small writes and one process per command) and the read-only run (10 to 13 times, four client processes talking to postgres over a unix socket) are in the same range, while the CPU-only and network-bound workloads are not: the node loop 2.4 to 3.6 times (the CPU difference alone is 2.4), redis 3.6 to 3.9 times (better than Linux runsc's 5.4 times on its own runner), python's sqlite and sha256 job 3.6 to 4.4 times. The rewrite modes cost 1.5 times on the node loop (2.04 against 1.34 s), which has no file or process work.
3. **Java does not work.** In native mode and with v0.3.0, `java -version` and `javac -version` run, but `javac` of the 20-line program ran into the 180 s kill timeout in all three runs of both columns (no `.class` file, so the run fails too); in the rewrite and rewrite-fxsave modes `java` and `javac` die at start with `symbol lookup error: /opt/java/openjdk/bin/../lib/libjli.so: undefined symbol: freastrcmp, version GLIBC_2.2.5`. The file is intact (`sha256sum libjli.so` is `97ba6c83...466a` in every mode and on Linux native), the name is not (`freastrcmp` for what looks like `fread`/`strcmp`, a byte lost; the owner's dev VM saw the same error in rewrite-fxsave mode). Results 2w (merged into this branch after the run, so not in these numbers) traces the rewrite-mode error to data in executable ELF segments patched as code and fixes it (ADR 0029); the run here predates that, and where `javac` stops in the native modes is not found.

## Not measured, for the owner

- Java wall time and the 8-thread program on Windows (see cost 3), and any Windows column on the same CPU as the Linux ones.
- The v0.3.0 column's mode was not read back from the engine.
- Runs 46247150111 (socket URL regex in `apps-run.ps1` broken: every command failed, green job) and 46247733662 (cancelled) are not used.
- Not in the table: network throughput, cold images (pull), multi-container runs.
