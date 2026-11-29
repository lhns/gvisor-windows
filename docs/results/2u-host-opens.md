# 2u: host opens per file, and the "out of memory" start failure

Branch `host-opens`. Track E items 0 and 1, after results 2t (the store is mounted `cache=watched`).

Verdict: the engine on the development VM failed to start because Microsoft Defender's behaviour monitoring blocked the stub executable, not because memory ran out; runsc now says so in the engine's `.err` file, and the stub is one file per build at a stable path (ADR 0028), which Defender still blocks on this VM. The host layer's opens per unpacked file went from about 13 to 5.6 (counted in CI with an unpack-shaped test). Since the opens are what an unpack costs on the VM, that should make it roughly twice as fast there. It is not measured: no engine starts on the VM until the owner acts on Defender.

## 0. "creating process: out of memory"

Cause: since 2026-11-29 01:00:36, Defender reports `Behavior:Win32/DefenseEvasion.A!ml` (ThreatID 2147738096, severity 5, behaviour ML) for every `winstub-*.exe` that runsc starts, and quarantines it. `CreateProcess` of the stub fails with `ERROR_VIRUS_INFECTED` ("Operation did not complete successfully because the file contains a virus or potentially unwanted software"). `Get-MpThreatDetection` lists runs of the aaf7e943 build and of v0.4.0 (`...\Temp\ppab040\podman-portable\v0.4.0\runsc.exe`, 01:02:46). Signatures 1.463.514.0, last updated 2026-11-28 14:43. It is not VM memory state, and a reboot will not clear it.

Where the cause got lost: `kernel.LoadTaskImage` (`pkg/sentry/kernel/task_image.go:150`) maps any `NewAddressSpace` error to `syserr.ErrNoMemory`. It logs the cause only as a warning, and without `--debug` runsc discards its log. So the engine's `.err` file said only `runsc: starting the container: creating process: out of memory`. An exec inside a running sandbox takes the same path and gets ENOMEM. The earlier `netavark ... unable to execute "nft": Cannot allocate memory` fits this (inferred from the timing; that run's log was not kept).

Fix (`pkg/sentry/platform/winstub/platform_windows.go`): when `NewAddressSpace` gives up, winstub writes the cause to stderr (at most every 10 s, and a caller that skips the write waits for one in progress, because runsc can exit first). For `ERROR_VIRUS_INFECTED` and `ERROR_VIRUS_DELETED` it adds a hint. On the VM without `--debug`:

```
2026/11/29 02:37:44 winstub: cannot start a stub process (the guest sees out of memory): CreateProcess: Operation did not complete successfully because the file contains a virus or potentially unwanted software.; an antivirus program blocked the stub executable (Microsoft Defender: see Protection history)
runsc: starting the container: creating process: out of memory
```

Stable stub file (ADR 0028): the stub is now `winstub-<hash>.exe` next to `runsc.exe`, or in `%LOCALAPPDATA%\gvisor-windows\stub`. It is written once and reused, instead of a fresh `%TEMP%\winstub-<random>.exe` per start. On the VM, Defender blocked it as well (detection at 02:34:20 on `...\dev-aaf7e943\winstub-c1ef4edded157cc8.exe`). An exclusion now has one file to name.

Facts:

- **Stub bytes.** The stub is the same in v0.4.0 and today by source, but no hash of the two was taken. `pkg/sentry/platform/winstub/pe` and `stubasm` have no change between v0.4.0's pin (c3a491380) and `windows` (09d5132a0). `pe.Stub` has no time or random input.
- **What changed at 01:00 is open.** The Track 0 runs on 2026-11-28, up to about 22:36 and after the 14:43 signature update, were not blocked. The bytes did not change, so a cloud verdict or the ML model is the likely change, not our build.
- **GitHub's runners do not scan.** The new podman-windows step (runs 46208570626, 46211344760) prints, on all 6 jobs: `AMServiceEnabled True`, `RealTimeProtectionEnabled False`, `BehaviorMonitorEnabled False`, `IsTamperProtected False`, signatures 1.463.443.0, no detections. So CI never sees this block. It probably also explains why an open costs 0.1 ms in CI and 1 to 3 ms on the VM.

## 1. Host opens per guest operation

Counter: `winhost.CountOpens` / `winhost.Opens` (off by default) counts each `NtCreateFile` of the host layer by kind:

- by file ID,
- relative to a directory,
- the metadata stream,
- absolute path,
- not found,
- the watch's own opens, apart (they run on the watch goroutine).

`TestVFSHostOpensPerOp` (gofer) runs a watched mount through the VFS the way c/storage unpacks: a 0700 layer directory, then 5 directories of 20 files each. For each file it does:

- lstat (missing),
- create (O_CREAT|O_EXCL|O_TRUNC, 0644),
- two 32 KiB writes, close,
- lchown 0:0,
- chmod (0755 for every fourth file, else 0644),
- utimensat, stat.

Then it renames the layer into place and rewrites `layers.json` by rename 5 times. The test bounds every row.

Opens per call (CI, windows-fs). "before" is the first counted run (46208866952). That run used one directory per file with a rename in each, which flushed the directory cache every time. It measured lstat 2, create 5 (with the file's lookup in it) and mkdir 3; the column gives what those come to in the unpack layout (derived, not counted). The step A column counted the watch's opens with the guest's (about 0.9 per file); the final column counts them apart.

| operation | before (derived) | step A (46209869993) | final (46211298615) |
|--|--|--|--|
| lstat (missing) | 1 | 1.05 | 1.05 |
| create 0644 | 3 (dir by ID, create, stream read) | 1 | 1 |
| write (each) | 2 (open by ID, noteSelf) | 2 | 1 |
| lchown, no change | 0 | 0 | 0 |
| chmod, no change | 3 | 2 | 0 |
| chmod 0755 | 4 | 4 | 2 |
| utimensat | 2 | 2 | 1 |
| stat | 0 | 0 | 0 |
| mkdir 0755 | 3 | 1.2 | 1.2 |
| rename of the layer | 7 | 5 | 5 |
| per file (the rows above) | about 13 | 11.5 (about 10.6 without the watch) | 5.55 |

The watch adds about 1 open per file on its own goroutine: a Modified event opens the file by path to compare it with the state of our own write. That cost is not on the guest's path, and it was there before.

What was cut, and why it is safe:

- **create**
  - The parent comes from the lookup cache of directory handles. A relative create needs no rights on the root handle, and the standard-user leg (directfs-user) passes.
  - The stream is not read back: create knows what it wrote.
- **rename**
  - The source and the target are probed for ID and directory-ness without reading the stream.
- **metadata cache** (`metacache_windows.go`)
  - The stream, or the defaults when there is none, is remembered by file ID for 200 ms after a create, a lookup or a stream write.
  - A chown or chmod to what the file already has opens nothing. One that changes the mode writes the stream without reading it first.
  - Only another sandbox on the same folder could write the stream within those 200 ms.
- **own-write records** (`noteOwnWrite`, `noteOwnAttrs`)
  - Writes and attribute changes record the file's state (write time, size) through their own handle before closing it. Before, `noteSelf` opened the file again after the close.
  - NTFS stamps the write time of a written handle when the handle is closed, so a write first sets the time to now through the handle. A time set that way is not stamped again (`TestOwnWriteTimeKept`).
  - This happens only while the mount is watched (only then do writes ask for attribute rights). `TestWatchIgnoresOwnUnpack` checks that an unpack by the guest produces no change report.
- **Tried and reverted: keeping the create handle for 200 ms** (9356203fd; 2.3 opens per file). With the handle open, Windows programs could not open the file without `FILE_SHARE_DELETE` ("being used by another process"), and could not replace it with `MoveFileEx` ("Access is denied"). windows-fs run 46210429195 failed 9 tests on this. Only the metadata is kept now (06dcf84b6).

Directory rename retry (results 2t open item): `winhost.Rename` retries a directory rename refused with EACCES or EBUSY 5 times, waiting 10, 30, 60, 120 and 400 ms, and closes its cached directory handles before each try. In CI, with a file or a subdirectory below held open by another handle for 50 ms, the rename succeeded on the fourth try after about 104 ms. Held throughout, it fails after about 0.63 s (`TestRenameDirectoryRetriesWhileHeld`).

## Measurements

CI podman-windows, `modes=native,rewrite,rewrite-fxsave runs=2`, run 46211344760 (06dcf84b6), all 6 jobs green, seconds:

| step | 2t (46194101526) | this branch |
|--|--|--|
| 2 pull | 8-18 | 7-15 |
| 5 build-apt | 12-24 | 12-23 |
| 7 port-publish | 8-13 | 6-12 |

The difference is within noise, as expected: an open costs about 0.1 ms on the runners.

Development VM: not measured. The engine does not start there, with any build, until the owner adds a Defender exclusion or the detection is withdrawn. Results 2t's 80 s for the 4236-file unpack is no baseline: it was measured with the "test" runsc, before 2t's own no-op chmod fix. The VM run needs its own baseline: the original runsc of the same podman-portable build and this branch's, on the same day, cold debian pull and the 4236-file unpack. The aaf7e943 launcher already mounts the store `cache=watched` (the debug log shows `options: [rbind rw case-sensitive cache=watched]`), so only the runsc swap of results 2t is needed, no hook.

## Open

- **VM runs after a Defender exclusion.** Measure the cold debian pull and the 4236-file unpack, then the A/B with and without an exclusion of the data folder (owner).
- **Ask Microsoft to withdraw the detection.** Reporting `Behavior:Win32/DefenseEvasion.A!ml` on the stub as a false positive is the owner's call. ADR 0028 says why the stub is not changed to avoid detection.
- **The lookup of a missing name.** It is 1 open per created file. The guest's directory was just created by the backend, so a "directory known complete" mark in the gofer could answer it.
- **The watch's opens.** It opens each written file by path once or twice per write. That is off the guest's path but uses the same slow opens on the VM. Matching by file ID through `ReadDirectoryChangesExW` (extended information has the ID, the write time and the size) would need no open.
- **Rename over a file.** It is still 7 opens: the glue's lookup for `pinIfOpen`, two directory opens by ID, source, target probe, `pinByName`.
