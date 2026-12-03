# 0041. A rootless Linux sandbox keeps owners the host cannot hold in a private xattr

- Status: Accepted
- Date: 2026-12-02

## Context
- `runsc --rootless` maps only the host user into the sandbox's user namespace. On directfs gofer mounts (the engine store and the share) the host `fchownat` to any other id fails with EINVAL.
- `dentry.setStat` drops that failure in shared interop on purpose (unpacking an image lchowns /etc/shadow), so a chown reported ok and was not kept. `getCreatedChild` fchowns a new file to its creator; that failed, the child was deleted and a non-root user could not create files or directories (EINVAL). Measured by the podman-portable isolation probes.
- Postgres in the Linux engine (chown/chmod EPERM at start) and a non-root process in a bind ("Invalid argument") come from the same cause. Windows hosts already keep Linux metadata in an NTFS stream (ADR 0007).

## Decision
- With the gofer mount option `owner_xattr`, which runsc adds to its directfs gofer mounts only when `--rootless` on Linux, the owner of a regular file or directory that differs from what statx reports is kept in the host xattr `user.gvisor.owner`, `"<uid>:<gid>"` in the sentry's ids (for a uidmap container e.g. 100000).
- Every directfs statx path (new inode, metadata update, revalidation, restore) replaces uid/gid by the xattr when present. The owner statx reports is the default and is never stored; a chown back to it removes the xattr. A partial chown merges with the current owner.
- A create that cannot chown (EINVAL) stores the xattr; if that fails the create fails and the child is deleted, so a non-root creator's file is never root's (a root setuid file via `open(O_CREAT, 04755)`). Symlinks, fifos, sockets and devices cannot carry user xattrs and keep the default owner; the gofer's socket bind tolerates the same EINVAL.
- The application can never get, set, remove or list the name, on any gofer mount: EOPNOTSUPP like the other refused namespaces (`--allow-suid` is on, so a settable owner would forge root setuid files).
- Rootful runsc, other mounts and Windows are unchanged.

## Consequences
- chown, create and stat on volumes and the share behave like rootful Linux for files and directories; symlink, fifo, socket and device owners stay the default.
- The host file system must support user xattrs, and the sandbox needs write access to the file (it has CAP_DAC_OVERRIDE and the file is the host user's); otherwise create fails with the xattr's errno and chown is dropped as before.
- One more fgetxattr per statx of a file or directory on these mounts. Files an `O_PATH` control FD stands for (not openable even with the capabilities) read as the default owner.
- The xattr survives on the host: copying a store folder as the host user keeps it only if the tool copies xattrs.
