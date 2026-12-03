# 3t: a space reserve for the engine, and the Linux engine on a full share

Verdict: with the reserve (ADR 0044, 256 MiB by default), a container that fills the volume gets ENOSPC with 256 MiB still free. The engine then answers `info`, `version`, `ps`, `create` and `run`, and everything works again after the files are deleted. This matches rootful Podman on an ext4 volume that reserves 256 MiB for `CAP_SYS_RESOURCE`, on all three targets.

The Linux engine's failure to recover from a full volume had one cause: the Sentry kept deleted share files open from its dentry cache. With `park-handles=off` on the Linux share (ADR 0045), its four zero-free rows pass and are gated again.

Nodes: `fs-engine-space-reserve-build` (here), `engine-linux-full-store-recovery` (podman-portable). Branches `space-reserve` in both repos. ADRs 0044 (reserve) and 0045 (park-handles=off on Linux).

## Why the Linux engine did not recover

- **Rows.** `fill.share.recover`, `fill.store.container`, `fill.store.engine` and `fill.store.recover` failed on linux-engine only, in every zero-free round (runs 47140474554, 47105841880).
- **The space never came back.** The probes now log free space after each delete. The share's fill files were deleted on the host, and `df` still showed 0 (run 47156436124). Every later row failed for that reason alone: the store fill could not even create its container (`write .../overlay-layers/.tmp-layers.json...: no space left on device`).
- **The Sentry held the deleted files.** A root watcher on the runner listed the sandbox's FDs every 10 s. After the delete, the Sentry still had a write FD and a read FD of `/share/fill` and `/share/fill2`, both `(deleted)`. The fill container had already exited.
- **Cause.** A gofer dentry keeps the file's host FDs until the dentry is destroyed. A dentry with no users stays in the dentry cache (up to 1000 per mount). A file deleted from outside therefore keeps its blocks for as long as the cache keeps it.
- **Not a stuck engine or a corrupt database.** Podman answered `ps`, `inspect` and `logs` throughout. `info` failed only because it records the exit code first, as on Linux (3q).
- **Engine log.** It stopped at 16 KiB because it sat on the full volume. The fill job now links the log folder to `/tmp`.
- **Fix (ADR 0045).** The Linux gofer mount takes `park-handles=off`: a regular file's dentry is dropped, FDs and all, once no guest reference is left. podman-portable sets it on the Linux share. Windows did not have the problem because its inodes hold no handle.

## The reserve (ADR 0044)

- **The rule.** This is mount option `reserve=<bytes>` on gofer mounts: host-folder mounts on Windows, gofer binds on Linux.
  - A writer without `CAP_SYS_RESOURCE` in the sandbox's root user namespace gets ENOSPC once the volume's free space is below the reserve. That covers growing writes (cut short at the reserve), fallocate, truncate-up and creates.
  - Inside the engine, Podman, conmon and crun keep the capability. Containers don't have it, as Podman's default set lacks it.
- **Free space** comes from the mount's statfs. The answer is cached for 100 ms while more than 256 MiB above the reserve, and asked again on every checked call closer than that.
- **podman-portable** puts it on the store and share binds, 256 MiB by default. `start --disk-reserve <MiB>` changes it (0 = off), and the value is kept like `--share`.
- **The baseline for comparison.** The fill-linux-podman job with the reserve on runs `tune2fs -r 65536 -u 65534 -g 65534`. That makes ext4 keep 256 MiB that only `CAP_SYS_RESOURCE` reaches, the same rule as ours.
- **Probe rows.** The fill jobs run twice: reserve off (rows `fill.*`, zero free, as before) and reserve on (rows `reserve.*`).
  - The reserve rows add `reserve.share.left` and `reserve.store.left`: kept if at least 128 MiB is free right after the fill.
  - `reserve.share.api.create` is gated, since the engine's create must work.
  - `reserve.share.api.run` runs a container while the volume sits at the reserve. On ours `run` works (linux-engine, windows-native). On the ext4-reserve baseline it fails inside crun (`open //run/.containerenv: No such file or directory`, run 47166387940), though `create` works there; the cause is not investigated. The table lists this as an accepted difference: keeping `run` working is what the reserve is for.
- **Free space right after the container's fill:**

| target | share fill | store fill |
|---|---|---|
| linux-podman (ext4 reserve) | 285339648 | 285392896 |
| linux-engine | 285298688 | 285208576 |
| windows-native | 268451840 | 268455936 |

  Windows stops 16 KiB above 256 MiB. On Linux the extra ~16 MiB is ext4's own metadata reserve, which counts in `f_bfree` but not in `f_bavail`.
- **Tests.**
  - Unit tests `TestVFSReserve*` (refresh rules, partial writes, the capability bypass, statfs errors).
  - `TestVFSSpaceReserveFullVolume`: a reserve above the volume's free space makes it count as full. Grow, truncate, fallocate, create, mkdir and symlink give ENOSPC without the capability and work with it, and overwrites inside the size always work.
  - `TestVFSSpaceReserveFarBelowFree`.
- **Holes (in the ADR).** The engine's own writes use the reserve: image pulls, conmon's container logs, overlay copy-up, and `--privileged` containers. A shared writable mmap's write-back is not checked. It is not a quota against programs outside the sandbox.

## Runs

| run | what | result |
|---|---|---|
| podman-portable 47140474554, 47105841880 | before: zero-free rows | linux-engine: share.recover, store.* fail |
| podman-portable 47156436124 | diagnosis (log off the volume, root FD watcher) | free 0 after the delete; the Sentry holds `/share/fill` and `fill2` `(deleted)` |
| podman-portable 47159916768 | red: new probes, runsc pinned at 6daea92d5 | linux-engine `fill.share.recover` and `fill.store.*` fail. Reserve rows on linux-engine and windows-native: `left used`, `engine dead`, `create ENOSPC`. linux-podman with the ext4 reserve: `kept`, `alive`, `ok` |
| podman-portable 47159933880 | green: runsc `space-reserve` | every fill and reserve row matches linux-podman on all three targets; table: no gaps |
| podman-portable 47166387940 | the pinned runsc, with the new `run` row | one gap: `reserve.share.api.run` ok on ours, fail on the baseline (above); accepted |
| gvisor-windows 47158917382, 47160781719 | windows-fs | green, new tests pass (also as a standard user) |
| gvisor-windows 47158924479, 47158930691, 47158937353, 47159040193 | windows-runsc, windows-sentry-guests, windows-platform, podman-windows (native, rewrite, rewrite-fxsave) | green |
