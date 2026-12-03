# 0039. NTFS junctions in a host folder are symlinks, with targets the guest resolves itself

- Status: Accepted
- Date: 2026-12-02

## Context
- winhost opens everything with FILE_OPEN_REPARSE_POINT, so a junction (reparse tag IO_REPARSE_TAG_MOUNT_POINT) was an unreadable directory: EIO on read and write, in the share and out of it (podman-portable isolation probes). Nothing escaped, but Linux gives ENOENT for an absolute symlink out of a bind mount, which resolves inside the container.
- An absolute NTFS symlink was returned as `C:/dir`, which the guest resolves relative to the link.

## Decision
- A junction is reported as a symlink exactly like an NTFS symlink: S_IFLNK 0777 in stat, DT_LNK in listings, Readlink returns the target. The target is never opened on the host; the guest follows the link.
- Targets of junctions and of absolute symlinks map to Linux paths: inside the mounted folder a relative path from the link's own directory (`../inner`, `.`), so reads and writes through it stay in the share; anywhere else an absolute path with the lowercased drive letter as first component (`/c/isoout`), which the guest resolves in its own root (ENOENT as on Linux). Names compare case-insensitively.
- The mount-point reparse buffer has no Flags field: its names start at offset 16, not 20.
- Unlinking a junction (or directory symlink) deletes the reparse point only: the open retries without FILE_NON_DIRECTORY_FILE, with FILE_OPEN_REPARSE_POINT, and only for a link.
- A mode change on a native symlink is ignored, not EOPNOTSUPP (Linux ignores it; a layer copy sends one with every chown).

## Consequences
- A junction that points inside the share works in the guest; one that points out is dangling, not an escape.
- A volume mount point (same tag) shows as a symlink too.
