# 3v: A SQLite commit's directory sync costs almost nothing

Verdict: the node's premise was wrong. A SQLite rollback-journal commit in a container does make a fourth flush call on the host, and Windows SQLite does not. That call is the directory sync that Unix SQLite does after it creates the journal. But it costs 0.04 to 0.28 ms per call, against 3 to 12 ms for each of the three file flushes. So almost all of the 15 s that 1000 commits spend flushing (podman-portable `docs/sqlite-rollback-journal.md`) goes to the same three flushes Windows SQLite does. There is nothing measurable to cut, and the semantics stay unchanged (no ADR).

The branch keeps two small changes:
- **A plain flush for directories.** A directory's fsync or fdatasync now goes through `winhost.SyncDir`, which calls `FlushFileBuffers`. Before, an fdatasync on a directory used `NtFlushBuffersFileEx` with `FLUSH_FLAGS_FILE_DATA_SYNC_ONLY`. Microsoft's docs say that flag "is not valid with volume or directory handles". NTFS accepted it on the runners, but a host that refused it would have turned the data-sync flush off for every file in the process (`flushDataSync`).
- **Its own profile label.** `FlushFileBuffers (SyncDir)` keeps directory flushes apart from file flushes in `GVISOR_PROFSTATS`.

Node: `fs-dir-fsync-cost`. Branch `dir-fsync`. podman-portable branch `dir-fsync` (from `defects-2`).

## Which call is the fourth flush

- **Guest side:** `directoryFD.Sync` reaches `winHandle.SyncData`. The Linux strace in podman-portable's job `sqlite-linux` shows the journal created and unlinked once per commit. `steps.py` replays the same file operations step by step.
- **Host side, before this branch:** `winhost.SyncData(dirID)`. The parked open fails for a directory (`FILE_NON_DIRECTORY_FILE`), so the call opens the directory by ID instead and makes a data-sync flush.
- **The profile matches.** Of 1000 commits, about 1000 opens per kind are extra, and there are 4044 data-sync flushes (run 47100662513).

## Measured (podman-portable workloads, sqlitediag, all three modes)

`steps.py` now syncs the directory with `fdatasync`, as SQLite does (before, it used `fsync`).

- Run [47214308008](https://github.com/lhns/podman-portable/actions/runs/47214308008): the engine before this branch (exe of run 47096951447).
- Run [47215929375](https://github.com/lhns/podman-portable/actions/runs/47215929375): the engine built from this branch (1c5d934ae).

The figures are medians of 300 commits, in ms.

| run | mode | where | sync_journal | sync_dir | sync_journal_2 | sync_db | commit |
|---|---|---|---|---|---|---|---|
| before | native | volume | 4.93 | 0.16 | 2.54 | 1.22 | 11.60 |
| before | rewrite | volume | 4.39 | 0.14 | 2.65 | 1.28 | 10.96 |
| before | rewrite-fxsave | volume | 8.41 | 0.23 | 4.58 | 2.18 | 19.67 |
| before | three modes | share | 4.68-8.13 | 0.12-0.23 | 2.58-4.29 | 2.37-4.17 | 13.2-21.5 |
| this branch | native | volume | 4.47 | 0.20 | 2.74 | 1.34 | 11.63 |
| this branch | rewrite | volume | 5.51 | 0.20 | 3.24 | 1.59 | 13.78 |
| this branch | rewrite-fxsave | volume | 5.78 | 0.10 | 3.01 | 1.45 | 12.61 |
| this branch | three modes | share | 5.11-6.19 | 0.10-0.23 | 2.97-3.57 | 2.74-3.42 | 14.4-17.0 |

`sync_dir` includes the guest's open and close of the directory.

**Host calls of 1000 commits on a volume, this branch** (`GVISOR_PROFSTATS`, sqlw.py):

| mode | `FlushFileBuffers (SyncDir)` calls, total | ms per call | file data-sync flushes, total | ms per call |
|---|---|---|---|---|
| native | 1001, 284 ms | 0.28 | 3043, 12712 ms | 4.2 |
| rewrite | 1001, 244 ms | 0.24 | 3043, 17038 ms | 5.6 |
| rewrite-fxsave | 1001, 44 ms | 0.04 | 3043, 36992 ms | 12.2 (one slow runner: a 38 s writer) |

- **The plain directory flush is as cheap as the data-sync one was.** Per commit, `sync_dir` is 0.10 to 0.23 ms in both runs.
- **The engine commit still costs 0.71x to 1.11x a Windows Python commit on the same disk, in both runs.** `delete-commit-vs-native-*` passed everywhere.
- **Why it is cheap:** presumably the journal's data-sync flush just before it has already written NTFS's log, so the directory flush finds nothing left to write. This was not traced further, since there is no cost left to cut.

## Tests

- `winhost.TestSyncDir`: a file's fdatasync counts no directory flush, and a directory sync counts exactly one. Afterwards the data-sync flush of files is still on.
- `gofer.TestVFSDirectorySync`: fsync and fdatasync of a directory fd succeed and each flush the host directory once.
- Both passed in windows-fs run [47215970289](https://github.com/lhns/gvisor-windows/actions/runs/47215970289).

## Gates (this branch, code of 1c5d934ae)

- windows-fs [47215970289](https://github.com/lhns/gvisor-windows/actions/runs/47215970289): green. The first attempt failed only `TestRenameDirectoryRetriesWhileHeld`, a timing test this branch does not touch (a refused rename took 3.47 s); the rerun passed.
- windows-sentry-guests [47295692146](https://github.com/lhns/gvisor-windows/actions/runs/47295692146), windows-runsc [47295697059](https://github.com/lhns/gvisor-windows/actions/runs/47295697059), podman-windows in three modes [47295707990](https://github.com/lhns/gvisor-windows/actions/runs/47295707990): green.
- windows-profile appspeed [47295716549](https://github.com/lhns/gvisor-windows/actions/runs/47295716549): stage2-check has no FAIL row. The flush rows are in the range of results 3f: fsync costs 1.02x, 1.09x and 1.38x a Windows flush, and fdatasync 0.52x, 0.61x and 0.91x (native, rewrite, rewrite-fxsave).
