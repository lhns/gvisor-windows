# 3f: Faster durable writes on host folders (data-sync flush and parked handles)

Verdict: in CI a container fdatasync now costs 0.45x to 0.95x a plain Windows flush and an fsync 0.86x to 1.5x, within the 2x limit in every mode; host opens behind a write + sync fall from 2.1 to about 0.01; pgbench -i takes half the time and TPC-B runs 1.9 times faster; on the dev VM, where the limit was missed (2.26x and 2.12x), fdatasync now costs 0.77x and fsync 0.95x a plain Windows flush.

Nodes: `fs-fsync-flush-fix`, `fs-host-handle-cache`. ADR 0032. Branch `fsync-flush`.

## Before: the dev VM

Results 3d, "Dev VM: durable write". The build was dev-043e401f (gvisor-windows 45b330f1a), rewrite-fxsave, `pg_test_fsync -s 2` in postgres:16 on a volume. There were five rounds, each between two Windows flush sets (`winflush.ps1`):
- **Ratios** (median of 5): fdatasync 2.26x and fsync 2.12x a plain Windows flush. The plain flush took 8 to 12 ms; the container took about 17 to 25 ms.
- **Host calls, one `pg_test_fsync` run:**

  | call | calls | ms each |
  |---|---|---|
  | `FlushFileBuffers` | 1783 | 16.1 |
  | open by ID | 6745 | 0.34 |
  | `CloseHandle` | 6745 | 0.11 |
  | `WriteFile` | 4781 | 0.12 |
  | write-time set | 4781 | 0.06 |

- **The same disk from PowerShell:**
  - plain `FlushFileBuffers`: 7.5 to 18 ms;
  - `NtFlushBuffersFileEx` with FLUSH_FLAGS_FILE_DATA_SYNC_ONLY: 7 to 8 ms;
  - opening and closing a handle per write and per flush: 27 to 37 ms.
  - The `mt` rows (write time set) were invalid: Windows PowerShell 5.1 lacks `File.SetLastWriteTimeUtc(SafeFileHandle)`. `winflush.ps1` now sets the time through `SetFileTime`, so the `mt`, `mtds` and `ocmt` rows are valid on the dev VM too.

## After: the dev VM

podman-portable dev-0f277a05 (pin gvisor-windows b42da9ca2, this branch merged), rewrite-fxsave, the same method (`vm-fsync.ps1`: five rounds, each `pg_test_fsync -s 2` between two Windows flush sets, ratio against their mean). Two runs; the first came right after the new version unpacked about 800 MB, so the disk was still busy (plain flush 31-86 ms, against 8-12 ms on 2026-12-01 morning):

| run | plain flush ms | fdatasync / flush, median (min-max) | fsync / flush, median (min-max) |
|---|---|---|---|
| 1, right after the unpack | 31-86 | 1.22 (0.47-1.68) | 0.85 (0.53-2.96) |
| 2, version already unpacked | 17-35 | 0.77 (0.59-6.13) | 0.95 (0.36-3.30) |

Both medians are under the 2x limit in both runs. Single rounds still swing widely on this disk (one round of run 2 at 6.13x and 3.30x, with its flush sets at 34.6 ms), so the median, not a single round, is the figure. Before: 2.26x and 2.12x (results 3d).

## What changed

- **fdatasync is `NtFlushBuffersFileEx(FLUSH_FLAGS_FILE_DATA_SYNC_ONLY)`** (`winhost.SyncData`, plumbed through `hostHandle` and `handle.syncData`). fsync stays `FlushFileBuffers`.
- **Parked handles** (`writecache_windows.go`, ADR 0032). The second write, sync or read of a file within 1 s parks a handle by ID; it is closed after 1 s idle. The write time is set through the handle on its first write. Later writes only leave it pending, until fsync, the close or the ticker. `Stat` reports the pending time meanwhile.
- `speed_runs` input for the windows-profile speed job (mode:label:env, like `appspeed_runs`).

## Which part buys what (CI)

Run [46654775039](https://github.com/lhns/gvisor-windows/actions/runs/46654775039) used a temporary switch `GVISOR_WINHOST_SYNC`, since removed. All rounds were rewrite-fxsave on one runner. The values are ms per op and ratios to the interleaved Windows flush, median of 5 sets:

| variant | container fdatasync | container fsync | fdatasync / flush | fsync / flush | synctrace write + fdatasync | write + fsync |
|---|---|---|---|---|---|---|
| before (open/close per call, time set per write) | 3.42 | 3.27 | 1.02 | 0.97 | 4.47 | 4.09 |
| data-sync flag only | 3.50 | 3.44 | 1.05 | 1.04 | 3.49 | 3.22 |
| parked handles only (full flush for both) | 5.44 | 5.54 | 1.54 | 1.66 | 3.73 | 3.68 |
| both (commit 3a1c94290: handles by name, pending time set before fsync) | 1.62 | 3.27 | 0.49 | 1.03 | 2.00 | 3.80 |

- **The data-sync flag alone buys nothing.** Each write still sets the write time and each close stamps it, so the flush commits metadata anyway. The data-sync flush cost 4.07 ms per call in synctrace, against 4.58 ms for the full flush before.
- **With parked handles, the data-sync flush finds no metadata to commit:** 2.88 ms per call in synctrace, and fdatasync drops to half a plain Windows flush.
- **Parked handles alone, with full flushes,** made `pg_test_fsync` slower in this run (1.54x and 1.66x), but synctrace faster (3.58 ms per flush against 4.58 ms). This was one round per variant, and the cause is not known. It is not a shipped configuration.
- **In CI an open costs about 0.02 ms, so the cache's own saving does not show here.** The dev VM's opens cost 0.34 ms each, and the PowerShell open/close variant there is 2 to 3 times a plain flush, so the cache should matter more there.

**Host opens per op** (synctrace, 3000 guest syncs, `GVISOR_PROFSTATS`):
- Before: 7868 opens by ID. Of these, 6392 were for writes and syncs, 2.1 per op.
- After: 25 parked write handles and 16 parked read handles opened, about 0.01 per op.
- The 1476 other opens by ID are the same in both (stat and lookup).

## Final measurement

### pgstart, final commit

Run [46712547626](https://github.com/lhns/gvisor-windows/actions/runs/46712547626) on 61b5678e2, rebased onto windows 754e06332 (idle heap release, ADR 0033). Faster runner disk: the flush took 2.3 ms.

| mode | Windows flush, op median | container fdatasync | container fsync | fdatasync / flush | fsync / flush | synctrace write + fdatasync | write + fsync |
|---|---|---|---|---|---|---|---|
| native | 2.38 | 2.45 | 3.72 | 0.92 (0.49 to 2.12) | 1.40 (0.97 to 41.95) | 1.46 | 2.53 |
| rewrite | 2.27 | 1.25 | 2.49 | 0.51 (0.37 to 0.97) | 1.01 (0.74 to 1.64) | 1.48 | 2.55 |
| rewrite-fxsave | 2.25 | 1.25 | 2.50 | 0.50 (0.44 to 0.96) | 0.99 (0.89 to 1.43) | 1.48 | 2.64 |

- One native set had a 272 ms op, so its maximum ratio is 41.95x. The median ratios are within the limit.
- Host calls (synctrace): 24 write and 16 read handles opened; 46 write-time sets; data-sync flush 1.93 ms and full flush 2.45 ms per call.

An earlier run, before the rebase, is below.

Run [46672299670](https://github.com/lhns/gvisor-windows/actions/runs/46672299670) on 9ceaca895, pgstart job: two rounds per mode, five flush sets per round, ratios per set (median, min to max, n=10):

| mode | Windows flush, op median | container fdatasync | container fsync | fdatasync / flush | fsync / flush | synctrace write + fdatasync | write + fsync |
|---|---|---|---|---|---|---|---|
| native | 3.34 | 3.48 | 5.30 | 0.81 (0.51 to 1.12) | 1.29 (0.77 to 4.12) | 1.96 | 3.73 |
| rewrite | 3.39 | 3.51 | 5.49 | 0.91 (0.44 to 1.27) | 1.47 (0.89 to 1.57) | 2.04 | 3.88 |
| rewrite-fxsave | 3.28 | 1.81 | 3.63 | 0.50 (0.45 to 0.91) | 1.02 (0.92 to 1.38) | 1.99 | 3.61 |

- **The synctrace loops agree across modes.** write + fdatasync costs about 2.0 ms, 0.6x the flush; write + fsync costs 3.6 to 3.9 ms, 1.1 to 1.2x.
- **`pg_test_fsync` is bimodal per set.** Sets of fdatasync land at about 0.5x or at about 1.0x, and its fsync line in one mode or another at about 1.3 to 1.5x (native and rewrite in pgstart, rewrite-fxsave in appspeed of the same run): it moves by round, not by mode. Before (3b, and the before row above), CI gave about 1.0 to 1.2x for both.
  - fsync in `pg_test_fsync` is the one figure that got worse in CI. It stays under the 2x limit.
  - The cause is not known. A first try that set the pending time before each fsync measured 1.38 to 1.47x too (run 46660458224, pgstart). So the time set is not the cause, and leaving it out showed no gain either.
- **Host calls** (synctrace, 3000 syncs, profiled engine of the last round):
  - 24 write and 16 read handles opened and parked;
  - 2046 data-sync flushes at 2.93 ms each and 1000 full flushes at 3.70 ms each;
  - 44 write-time sets (one per parked handle and the ticker's), against 3324 before.
  - Opens per guest write + sync: about 0.01, against 2.1 before.

### appspeed

**Before and after on one runner:** run 46654775039, rewrite-fxsave, the old engine (switch `old`) against commit 3a1c94290 (handles by name, pending time set before fsync), median of 3:

| workload | before | after |
|---|---|---|
| pgbench -i -s 5 (s) | 4.32 | 2.22 |
| pgbench TPC-B (tps) | 485 | 909 |
| pgbench -S (tps) | 9417 | 10376 |
| TPC-B synchronous_commit=off (tps) | 1628 | 1658 |
| pg_test_fsync fdatasync (ops/s) | 404 | 864 |
| pg_test_fsync fsync (ops/s) | 391 | 407 |

**Final commit, rebased:** run [46712547626](https://github.com/lhns/gvisor-windows/actions/runs/46712547626) on 61b5678e2, appspeed job, `stage2-check.py`. This Windows runner's CPU matched Linux runsc's (CPU loop 0.78x to 0.97x). Every row passes but one.
- **Flush rows:**
  - fsync / flush: native 0.86x, rewrite 1.38x, rewrite-fxsave 0.97x;
  - fdatasync / flush: 0.45x, 0.88x, 0.63x.
- **pgbench -S:** 187 to 244 % of runsc, PASS.
- **pgbench -i -s 5:** 1.52 s, 2.04 s and 1.85 s, against 0.99 s in runsc.
- **TPC-B:** 797, 543 and 765 tps.
- **FAIL:** postgres time-to-ready right after the pull in rewrite mode, 3.56x (11.25 s against 3.16 s).

**Postgres start right after a pull** (x Linux runsc; limit 3x):

| | native | rewrite | rewrite-fxsave |
|---|---|---|---|
| before: recent appspeed on windows (coordinator, another runner) | 3.05x | 3.78x | 3.18x |
| after: run 46712547626 | 2.90x | 3.56x | 2.48x |

- **The two rows come from different runners and builds.** On one runner, the before and after engines gave rewrite-fxsave 8.88 s and 9.04 s (run 46654775039; first `container start to pg_isready`). So this change does not move the start after a pull: those first starts do not write repeatedly.
- **The rewrite miss is the first-run-after-pull cost** of node `platform-pg-first-run-after-pull`.

Earlier run, before the rebase: run [46672299670](https://github.com/lhns/gvisor-windows/actions/runs/46672299670), appspeed job, `stage2-check.py`.
- **The flush rows pass in every mode:**
  - fsync / flush: native 0.99x, rewrite 0.98x, rewrite-fxsave 1.44x;
  - fdatasync / flush: 0.51x, 0.49x, 0.95x.
- **pgbench -i -s 5:** 1.93 s (native), 2.10 s (rewrite), 2.10 s (rewrite-fxsave), against 1.06 s in Linux runsc.
- **Nine other rows fail on the raw factor:**
  - pgbench -S: 32 to 39 %;
  - TPC-B async, native: 43 %;
  - postgres time-to-ready: 3.27x to 3.41x.
- **These failures come from the runner, not the change.** This Windows runner's CPU loop was 1.74x to 2.13x Linux runsc's; CPU-corrected, the same rows are 68 to 75 % and 1.55x to 1.88x. On one runner, before and after (table above), pgbench -S and the async TPC-B did not move.

### Small files, unpack, build (speed job)

Run 46654775039, same runner, the before and after engines back to back, rewrite-fxsave, three runs each, seconds:

| step | before | after |
|---|---|---|
| `files_create` (20000 small files in the container's layer) | 36.6, 24.4, 26.6 | 21.1, 24.7, 27.6 |
| `pull` debian:12-slim (unpack into the engine store) | 11.6, 12.3, 11.7 | 23.2, 11.8, 10.9 |
| `build` (apt in a container) | 13.3, 13.2, 13.0 | 22.3, 11.6, 12.2 |

- Small-file writes and unpacks write each file once, so they keep the old path; no change is expected or seen.
- The first after-pull (23.2 s) and build (22.3 s) came in the first round. Final run 46660458224 (another runner) gave pull 6.6 to 7.5 s and build 8.0 to 8.8 s in rewrite-fxsave, with no slow first round.

## Tests

- **windows-fs:** runs [46656158691](https://github.com/lhns/gvisor-windows/actions/runs/46656158691), [46658711494](https://github.com/lhns/gvisor-windows/actions/runs/46658711494) and, on the final code commit 9ceaca895, [46672237923](https://github.com/lhns/gvisor-windows/actions/runs/46672237923). Both jobs pass in each, the second as a standard user.
- **New tests** in `writecache_windows_test.go`:
  - stat right after a write shows the new mtime while parked, with and without the watch, and the right time after expiry;
  - a guest utimensat survives the close;
  - fsync and fdatasync, including the data-sync flag on NTFS;
  - a guest replace onto a parked file does not fall back to delete + rename;
  - a guest rename of the directory of a parked file succeeds at once;
  - exclusive opens after the idle time;
  - in watched mode, own writes are not reported and a Windows write in between is;
  - reads see Windows writes, and unlink drops the handles.
- **Found on the way:**
  - A first version parked every handle. An editor-style safe save (Windows `MoveFileEx` replace) onto a file the guest had just written failed (`TestVFSSafeSaveKeepsMetadata`).
  - Opening the parked handle by name does not help: the replace still fails, and renaming the parent folder from Windows fails too.
  - Now only a file's second use parks a handle, by ID. The replace onto it fails for up to 1 s; the parent folder rename works.
  - A file deleted from Windows stayed reachable by ID through a handle parked before a pin, so the last unpin drops it (`TestWindowsRenamesAndDeletesOpenFiles`).
- **On 9ceaca895, the final code:**
  - podman-windows native, rewrite and rewrite-fxsave [46673547313](https://github.com/lhns/gvisor-windows/actions/runs/46673547313): pass. Rewrite failed once on a registry error during the debian pull, then passed on re-run.
  - windows-profile pgstart and appspeed [46672299670](https://github.com/lhns/gvisor-windows/actions/runs/46672299670).
- **On b766dfa8d** (before fsync stopped setting the pending time):
  - windows-profile fs-guests and fs-share [46660458224](https://github.com/lhns/gvisor-windows/actions/runs/46660458224): pass.
  - windows-sentry-guests [46658734917](https://github.com/lhns/gvisor-windows/actions/runs/46658734917)
  - windows-runsc [46658771103](https://github.com/lhns/gvisor-windows/actions/runs/46658771103)
  - windows-platform [46658803338](https://github.com/lhns/gvisor-windows/actions/runs/46658803338)
  - podman-windows native, rewrite and rewrite-fxsave [46658820877](https://github.com/lhns/gvisor-windows/actions/runs/46658820877)
  - all pass.
