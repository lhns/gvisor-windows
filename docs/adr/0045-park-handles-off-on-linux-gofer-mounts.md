# 0045. park-handles=off on Linux gofer mounts

- Status: Accepted (owner, 2026-12-03)
- Date: 2026-12-03
- Extends: ADR 0036 (the option, Windows host-folder mounts only) to the gofer mounts of runsc on Linux

## Context
- **The Linux engine did not recover from a full share** (podman-portable rows `fill.share.recover`, `fill.store.*`; results 3t). After a container filled the share and exited, deleting the fill files on the host freed nothing: `df` stayed at 0.
- **The sandbox held them open.** A watcher on the runner listed the Sentry's FDs: a read and a write FD of `/share/fill` and `/share/fill2`, both `(deleted)`, long after the container had ended (run 47156436124).
- **Why:** a gofer dentry keeps its host FDs until it is destroyed, and a dentry nobody uses stays in the dentry cache (up to 1000 per mount). A file deleted from outside keeps its blocks until that FD closes; on Linux without gVisor it frees at once, since no process holds it.
- **Windows does not have this:** a Windows host-folder inode holds no handle at all, and the share already parks none (ADR 0036).

## Decision
- **The gofer mount option `park-handles=off`** also exists on Linux. There it means that a regular file's dentry is dropped, with its host FDs, as soon as no guest reference is left, instead of going into the dentry cache. Directories and other files are cached as before. Default `on` (cached, as upstream).
- **podman-portable passes it on the Linux share,** as on the Windows share. The store keeps the cache: only the engine changes it, and it deletes through the Sentry, which drops the dentry itself.

## Consequences
- A file deleted on the host frees its space as soon as no container has it open, as on Linux.
- Each open of a share file walks its last path component again (one host open), the cost ADR 0036 accepted on Windows. Directories stay cached, so deep paths cost no more.
- Only files are affected; a directory deleted on the host while cached still holds its (small) blocks until the cache drops it.
- A runsc without this ADR does not know the option on Linux and ignores it with a warning, as before.
