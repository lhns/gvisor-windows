# 3b: Stage 2, postgres start and the durable-write ratio rechecked

Verdict: fxsave is no slower than rewrite; a host-folder watch bug behind 13 to 24 s starts is fixed, leaving rewrite-fxsave at 2.80x Linux runsc (median of 14), but the first runs after a pull still miss 3x; one container fsync costs 1.03x to 1.22x a Windows flush.

Nodes: `platform-fxsave-postgres-start`, `platform-pg-first-run-after-pull`, note on `ops-stage2-thresholds`. Branch `pg-start`.

## Method

New windows-profile job `pgstart` (`-f jobs=pgstart`, input `pg_modes`, default `native,rewrite,rewrite-fxsave,rewrite-fxsave,rewrite,native`). It runs every mode twice on one runner, in that order, so a mode is not tied to one moment of the runner. Each round uses a fresh engine folder (`tools/windows/podman/pgstart-run.ps1`) and runs these steps:

1. It pulls postgres:16, then runs `pgstart.sh` 7 times, each in a fresh container. This is `pgready.sh` with initdb and the server start timed apart.
2. It runs 5 sets of durable writes. Each set is a Windows flush, the container `pg_test_fsync -s 2` (fdatasync and fsync lines only), and a second Windows flush, so both sides see the same disk at nearly the same moment. Then come one set each of the flush variants below.
3. It runs the CPU loop of 2y 3 times.
4. It restarts the engine with `GVISOR_PROFSTATS=1` and runs `pgstart.sh` 7 more times, with a `runsc memdump` after each run. The memdump now also writes the profiling counters, so consecutive dumps give per-run counts.
5. It restarts the engine once more and runs `synctrace.sh`: 1000 writes of 8 KiB in place + fdatasync, the same with fsync, and 1000 appends + fdatasync. New host-call counters in winhost count the host calls behind them.

`typeperf` samples the disk, cache, CPU and Defender counters once a second next to the whole job. The Linux job (`pgstart-driver.sh`) runs the same scripts through runsc (systrap). `pgstart-table.py` prints the tables.

The Windows flush changed from 2y in three ways:
- Each set starts with 20 discarded warm-up ops.
- The file is preallocated to 16 MiB, and every write goes in place at offset 0, as `pg_test_fsync` and the WAL do.
- Every op is timed on its own.

The ratio divides the container's mean op time by the mean of the two flush sets around it. pg_test_fsync reports a mean too, so both sides use the same statistic. 2y measured the flush once, after all the apps, against a container number taken at another time. That is why its ratio swung with the disk: 1.1 to 3.0 ms normally, and 56 to 70 ms in one run of every mode.

Runs:
- [46425376765](https://github.com/lhns/gvisor-windows/actions/runs/46425376765) on `eb0b77136`, with the fix. All numbers below come from this run unless noted.
- [46411673643](https://github.com/lhns/gvisor-windows/actions/runs/46411673643) and smoke run 46408741427, before the fix: these show the slow state.
- [46421433669](https://github.com/lhns/gvisor-windows/actions/runs/46421433669), before the fix, with watch counters (no slow state that time).
- windows-fs [46421820515](https://github.com/lhns/gvisor-windows/actions/runs/46421820515), the new test failing on the old code, and [46423260694](https://github.com/lhns/gvisor-windows/actions/runs/46423260694), all tests passing with the fix.

The Windows runner of the final run was an AMD EPYC 7763 and the Linux runner an AMD EPYC 9V74, both with 4 CPUs. The CPU loop on Windows took 1.24x (native) to 1.53x (rewrite modes) the Linux time, so the Windows CPU was the slower one this time, unlike 2y.

## Postgres start

Times are host wall seconds from `podman run` to pg_isready, 14 runs per mode (7 per round, two rounds):

| mode | median (min to max) | x Linux runsc | first 3 of each round, median | CPU loop x runsc | initdb, median | server start to ready |
|---|---|---|---|---|---|---|
| native | 6.84 (6.50 to 11.47) | 2.33x | 8.27 | 1.24x | 4.29 | 0.65 |
| rewrite | 8.36 (8.02 to 12.80) | 2.85x | 9.75 | 1.50x | 4.81 | 1.15 |
| rewrite-fxsave | 8.21 (7.92 to 12.78) | 2.80x | 10.75 | 1.53x | 4.78 | 1.13 |
| Linux runsc | 2.93 (2.89 to 3.20), n=7 | 1.00x | 3.02 | 1.00x | 2.07 | 0.21 |

Rounds, in seconds: rewrite-fxsave 12.78 9.51 8.24 7.92 8.11 8.17 8.22, and 12.44 12.00 8.28 8.19 8.10 8.06 8.10. After an engine restart, the median is 8.48 s. rewrite-fxsave is within 2 % of rewrite, so fxsave costs nothing measurable here. Divided by the CPU ratio, it comes to 1.8x.

### What made the starts slow: the watch of the host folder ended

Before the fix, an engine sometimes switched into a slow state and stayed in it until it was restarted:
- In the smoke run, rewrite-fxsave ran 6.1 and 6.5 s, then 24.2, 20.9, 13.9, 13.9 and 13.6 s.
- In run 46411673643, native ran 9.9, then 17 to 24 s six times.
- In the same run, the profiled rewrite-fxsave session ran 7 to 8 s, then 21, 20 and 20 s.

Any mode could get it. The disk counters were quiet during it, with one CPU busy. The per-run counters show what changed (rewrite-fxsave profiled session, run 4 fast and run 5 slow):

| per run | fast (run 4) | slow (run 5) |
|---|---|---|
| guest `newfstatat` | 7053 calls, 106 ms | 7047 calls, 10371 ms |
| winhost opens by ID | 9439 | 403752 |
| guest `openat` | 940 ms | 2899 ms |

About 57 host opens per stat is the gofer revalidating every path component in every overlay layer. That only happens in `InteropModeShared`. A `cache=watched` mount drops to that mode for good when its watch ends (`watchEnded`). The watch's `ReadDirectoryChangesW` was issued from whatever OS thread the goroutine ran on. Windows cancels a pending read when the thread that issued it exits, and the Sentry's threads do exit: each winstub debugger loop locks its thread and ends with it.

The new test `TestWatchOutlivesCallerThread` calls Watch from a goroutine that exits while locked to its thread. On the old code it fails every time, with "read: The I/O operation has been aborted because of either a thread exit or an application request". With the fix it passes.

The link from this test to the engine is inferred, not observed. The slow state's signature is exactly what an ended watch causes, but no engine reported an ended watch: the counters that would show it came in run 46421433669, which happened to have no slow state in its 42 runs. So the 84 clean runs after the fix fit the explanation without proving it.

One other slow run had a different signature. In 46411673643, the native profiled session ran 20.80 s and then 6.13 s onward. In that run `FlushFileBuffers` took 7.4 ms per call instead of about 1 ms and file creates took 5 ms each, with no extra opens by ID. That was a slow-disk episode that recovered by itself, not the revalidating state.

The fix is in `winhost/watch_windows.go`: every read is now issued from one goroutine that holds its thread for the life of the watch. `WatchStats` counts overflows and ends, and memdump prints them. After the fix, the 84 Windows runs show no slow state and 0 ended watches.

### What is left: the first runs after a pull

The first one or two runs of a fresh engine take 9.5 to 12.8 s in every mode, native included, against about 8 s after that. On the same engine after a restart, the first run is only about 1 s slower. Some of the cost is first-exec patching: in the profiled sessions of 46411673643, "patched, first time" took 3.3 s in run 1 against 0.8 s in run 4. The rest comes with freshly pulled files and was not traced further.

Measured 2y's way, by the first three runs of a fresh engine, both rewrite modes still miss 3x:
- rewrite-fxsave: 9.51 s in one round (3.2x) and 12.00 s in the other (4.1x); 10.75 s pooled (3.67x).
- rewrite: 9.75 s pooled (3.3x).
- native: 8.27 s pooled (2.8x).

Whether the cost follows the run's place in the sequence or the time since the pull is not settled. Node `platform-pg-first-run-after-pull` holds it. 2y's rewrite-fxsave figures (9.98, 10.65, then 5.40 s) look like this first-run effect, not like the persistent slow state.

## Durable writes

Times are ms per op. The ratios are per set, median with (min to max), n=10 per mode. All ops are in place at offset 0 of a preallocated file:

| mode | Windows flush, set mean | container fdatasync | container fsync | fdatasync / flush | fsync / flush | guest loop: write + fdatasync | guest loop: write + fsync |
|---|---|---|---|---|---|---|---|
| native | 3.702 (3.444 to 4.246) | 3.948 | 3.925 | 1.07 (0.99 to 1.46) | 1.06 (0.99 to 1.52) | 4.43, 6.35 | 4.46, 12.72 |
| rewrite | 3.623 (3.435 to 3.906) | 4.400 | 4.303 | 1.22 (1.04 to 1.82) | 1.20 (1.02 to 2.10) | 4.16, 3.94 | 3.85, 4.09 |
| rewrite-fxsave | 3.628 (3.372 to 4.179) | 3.910 | 3.793 | 1.10 (0.96 to 1.53) | 1.03 (0.96 to 1.60) | 4.10, 4.07 | 4.03, 3.71 |
| Linux runsc | n/a | 0.143 | 0.142 | n/a | n/a | 0.21 | 0.19 |

Measured in place, the median ratio is 1.03x to 1.22x. The limit is 2x, and the worst single set was 2.10x (rewrite fsync). The 2y ratio of about 2x came from comparing against a flush taken at a quieter moment of the disk.

The append case is a second row. A Windows flush that appends to a new file costs 3.385, 3.316 and 3.349 ms, the same as in place. The guest loop that appends with fdatasync costs 5.66 to 5.88 ms in the rewrite modes, which is 1.7x. Native gave 6.41 ms and 35.48 ms, the second in a noisy round. So appending does cost the container more than the host, but stays under 2x apart from that noisy round.

### Host calls behind one guest sync

The trace session (rewrite-fxsave, 3000 guest syncs) counted these host calls in winhost:
- 3046 `FlushFileBuffers`
- 3319 `WriteFile`
- 3319 sets of `LastWriteTime`, each with 2 queries
- 7863 opens by ID and as many closes

Per guest write + fdatasync, that is one flush: no double flush, and no flush of a directory or of the metadata stream. Each `WriteAt` and each `Sync` opens and closes its own handle, about 2.6 opens per op.

The Windows-side variants put a cost on each difference (rewrite-fxsave rounds; each value is the median, over the sets, of the op median of a set):

| Windows flush variant | ms per op (op median) |
|---|---|
| plain `FlushFileBuffers` | 3.272 |
| + set the write time before each flush (as winhost does) | 3.262 |
| + open and close a handle for the write and another for the flush (as winhost does) | 3.374 |
| both | 3.379 |
| `NtFlushBuffersFileEx(FLUSH_FLAGS_FILE_DATA_SYNC_ONLY)`, flag value 4 (not checked against the SDK header) | 1.590 |
| write time set + that data-sync flush | 3.255 |

The extra host calls cost at most 0.1 ms, and the in-place container sync is about 0.2 to 0.8 ms above the flush's set mean. The Sentry's work per sync accounts for that: its `fdatasync` averages 4.7 ms over in-place and appending ops together.

A plain `FlushFileBuffers` already costs about two data-sync flushes, because NTFS commits the metadata as well. A data-sync-only flush would halve fdatasync, but only without the write-time set on every write, which dirties the metadata again (3.255 ms). That set is what keeps the watch from reporting the Sentry's own writes as foreign. Changing it touches the own-write signature, so it is a proposal for later, not built here.

## Changes

- `pkg/sentry/fsimpl/gofer/winhost/watch_windows.go`: the watch's reads are issued from one locked thread (the fix), and the new `WatchStats` counts watch overflows and ends.
- `watchthread_windows_test.go`: the reproducing test.
- `host_windows.go`, `metacache_windows.go`: host-call counters under `GVISOR_PROFSTATS` (open by ID, close, WriteFile, write-time set, query, FlushFileBuffers).
- `runsc/winrunsc`: memdump also writes the profiling counters and the watch counts.
- windows-profile: the jobs `pgstart-windows`, `pgstart-linux` and `pgstart-table`, plus the input `pg_modes`. The scripts are `tools/windows/podman/pgstart-run.ps1`, `tools/windows/bench/pgstart-driver.sh`, `pgstart-table.py`, `apps/pgstart.sh`, `apps/fsync.sh` and `apps/synctrace.sh`. `apps-run.ps1` is unchanged, so appspeed still measures the flush the 2y way and will keep showing about 2x; porting the interleaved flush there is the follow-up.
