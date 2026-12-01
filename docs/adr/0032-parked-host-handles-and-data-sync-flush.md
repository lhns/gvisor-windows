# 0032. Host file handles are parked for a second, and fdatasync flushes data only

- Status: Accepted (owner, 2026-12-01: build both the flush fix and a handle cache; the replace-by-rename cost below accepted after the CI results)
- Date: 2026-12-01

## Context
- **The limit.** A container fsync or fdatasync on a host-folder volume may cost at most 2x a plain Windows `FlushFileBuffers` on the same disk.
- **Dev VM** (results 3d, "Dev VM: durable write"): `pg_test_fsync` measures 2.26x for fdatasync and 2.12x for fsync. CI measures 1.01x to 1.50x.
- **Every host call opened and closed its own handle.** `WriteAt` and `Sync` each opened the file by ID and closed it again. In watched mode `WriteAt` also set the write time through the handle.
- **The cost.** Closing a written handle makes NTFS stamp the write time, so every flush also commits a metadata change. The data-sync flush (`NtFlushBuffersFileEx`, `FLUSH_FLAGS_FILE_DATA_SYNC_ONLY`) halves a flush, but only when no time change comes between the write and the flush: 1.59 ms against 3.26 ms in CI (results 3b).
- **Opening and closing per write and per flush** costs 0.1 ms in CI. On the dev VM it costs 27 to 37 ms against a 7.5 to 18 ms plain flush.

## Decision
- **fdatasync is a data-sync flush.** `hostHandle` gets `SyncData`. On NTFS it calls `NtFlushBuffersFileEx` with flag 4. If the host refuses the flag, the call falls back to `FlushFileBuffers` once for the whole process. fsync stays a full flush.
- **Parked handles.** `WriteAt`, `Sync`/`SyncData` and `ReadAt` take a handle from a per-file idle list, or open one, and put it back afterwards.
  - Writes and reads have their own handles: write data plus read and write attributes for writes, read data plus read attributes for reads. A write handle cannot be opened on a file the guest may only read.
  - A handle in use is never in the list, so concurrent calls do not share one and eviction never closes one in use.
  - A pinned file uses its pin, as before (`openID`, `closeID` and pins are unchanged).
- **Only a file's second use parks a handle.** The first use within a second gets a handle of its own, exactly as before. An unpack, which writes most files in one call, keeps its old cost and parks nothing.
- **Parked handles are opened by ID.** Any open handle, by ID or by name, makes a Windows `MoveFileEx` replace onto the file fail. One by name also blocks renaming the folders above the file; one by ID does not (`TestWriteCacheRenames`).
- **Eviction.** A handle idle for more than 1 s is closed by a ticker that runs every 250 ms. At most 64 handles stay parked per mount, and the oldest go first. `FS.Close` closes all of them.
- **Drops.** A file's handles are closed:
  - on guest unlink;
  - on a guest rename that moves or replaces it (a handle by ID would make the replace fall back to delete + rename);
  - at the last unpin (otherwise a file deleted from Windows would stay reachable by ID).
  - A handle in use when its file is dropped is closed when its use ends.
- **Write time.**
  - A parked handle's first write sets the write time through the handle, as `noteOwnWrite` did. From then on NTFS no longer stamps the time on that handle.
  - Later writes only record the time as pending, so a data-sync flush finds no metadata to commit.
  - The pending time is applied when the handle closes, and by the ticker at most the idle time after it became pending, also while writes go on (`TestWriteCacheTimeAppliedWhileBusy`).
  - fsync does not apply it: setting it before the flush showed no measured gain (results 3f) and makes the flush commit metadata. So a crash can lose up to about 1 s of mtime, never data.
  - Until then, `Stat` reports it.
  - A guest `utimensat` cancels it, so tar and `cp -p` times survive.
  - All of this holds with or without the watch. Only recording the state for the watch (`noteSelfHandle`) depends on watching, as before.

## Consequences
- **Windows programs, while the guest uses a file at least once a second, and for up to about 1 s after its last use** (from its second use on, reads included):
  - an exclusive open of the file fails;
  - a replace by rename onto it (`MoveFileEx`, an editor's safe save) fails with access denied;
  - Windows sees a write time up to about 1 s old.
- **Renaming or deleting the file, and renaming its folders, keep working.** The owner's stated cost was blocked folder renames and exclusive opens. A blocked replace by rename, also for files the guest only reads, is a further cost: `TestVFSSafeSaveKeepsMetadata` (an editor's safe save) passes only because its file is written once.
- **Measured** (results 3f): see there for the fsync ratios, host opens per op and the split between the flush flag and the handle cache.
- **Not covered.** A Windows write between two guest writes through a parked handle is overwritten by the guest's pending time when it is applied. The mtime can then step back by up to the idle time.
- **Tests:** `writecache_windows_test.go` covers:
  - times with and without the watch, after expiry and after a guest utimensat;
  - renames from the guest and from Windows;
  - exclusive opens after the idle time;
  - the watch's own-write recognition and a Windows write in between;
  - fsync and fdatasync.
