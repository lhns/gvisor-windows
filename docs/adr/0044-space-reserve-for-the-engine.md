# 0044. A space reserve that only the engine may use

- Status: Proposed (owner decision `fs-engine-space-reserve`, 2026-12-03, was to build a reserve; this ADR proposes its form)
- Date: 2026-12-03

## Context
- **A full volume stops Podman.** When a container ends, Podman writes its exit code to its sqlite database in the store. On a volume with no space left that write fails, and every later `info` (and the remote client's `version`) fails with "database or disk is full" until space is freed. Rootful Podman on Linux does the same (results 3q).
- **ext4 avoids it with reserved blocks.** Only a writer with `CAP_SYS_RESOURCE` (or the reserve's uid, root by default) may use the last 5 %. Our host volumes have no such reserve: NTFS has none, and the rootless Linux engine is not root on its ext4.
- **The store is one mount for both kinds of writes.** Podman's database and its layers, container upper dirs and volumes all live under `/var/lib/containers`. A reserve on the share alone would not cover a container filling its own root file system.
- **The writer is known.** Every guest write, create and allocate reaches the gofer file system with the writing task's credentials. Inside the engine, Podman, conmon and crun run with all capabilities; containers get Podman's default set, which has no `CAP_SYS_RESOURCE`.

## Decision
- **Mount option `reserve=<bytes>`** on bind mounts of the gofer file system: host-folder mounts on Windows (beside `park-handles=`, `dir-mode=`) and gofer mounts on Linux. Default 0: no reserve.
- **Who it stops:** a writer whose credentials lack `CAP_SYS_RESOURCE` in the sandbox's root user namespace, which is ext4's rule (without its uid shortcut, since containers run as root). The writer is the credentials of the call's context; through an overlay that is the task's, except for copy-up, which uses the mounter's (as Linux overlayfs does).
- **What it stops:** a write that grows a file, fallocate, a truncate that grows a file, and creating files, directories, symlinks, device nodes and links get ENOSPC once the volume's available space (statfs `f_bavail`) is below the reserve. A growing write that would cross it is cut short to the bytes above the reserve, as a write to a nearly full disk is on Linux. Writes inside the current size are not checked.
- **Free space** comes from the mount's own statfs, kept for up to 100 ms while more than 256 MiB above the reserve, and asked again for every checked call closer to it, so two mounts of one volume cannot overshoot by more than what they write in 100 ms.
- **podman-portable** passes `reserve=` on the store and share binds, 256 MiB by default on Windows and Linux; `start --disk-reserve <MiB>` changes it (0 turns it off) and is kept like `--share`.

## Consequences
- **On a full volume** containers get ENOSPC with the reserve still free; Podman records exit codes and `info`, `version`, `ps`, `create` and `run` keep answering. Deleting the files makes everything work again.
- **Writes of the engine use the reserve**, as root's do on ext4: image pulls, conmon's container logs (a container printing without end), copy-up, and containers run `--privileged` or with `--cap-add SYS_RESOURCE`. Data written back from a shared writable mmap is not checked (no writer).
- **It is not a quota.** Programs outside the sandbox see no reserve and can fill the volume.
- **The Linux baseline gets the same rule** in the isolation probes: its ext4 volume reserves 256 MiB for a uid nobody runs as (`tune2fs -r ... -u 65534`), so only `CAP_SYS_RESOURCE` reaches it, and the reserve rows compare like for like. The zero-free rows run with the reserve off.
- **A runsc without this ADR ignores the option** with a warning ("ignoring unknown mount option"), so a newer podman-portable still starts an older runsc, without a reserve.
