# 0055. Host access time for the image store

- Status: Accepted (owner, 2026-12-09, on the advisor's recommendation)
- Date: 2026-12-08

## Context
- **The gofer writes the guest's atime to NTFS.** `SetStat` on a host-folder mount sets `LastAccessTime` to the requested atime. containers/storage extracts a layer and sets every file's atime to the tar time, often months old.
- **A Temp cleaner then deletes fresh files.** A cleaner that deletes by last-access age (the Windows registry value `VolumeCaches\Temporary Files\LastAccess` is 7) removed freshly pulled image files that no container had read yet, and silently damaged images. Seen on dev machines: new layer files showed `LastAccessTime` = tar time, and a guest read refreshed it.
- **mtime is not the problem.** The guest's mtime must stay exact (build caches, `make`, tar).

## Decision
- **Mount option `host-atime`** on host-folder mounts (Windows only), beside `reserve=` and `park-handles=` (ADR 0044, ADR 0036). Default off.
- **With it,** a guest atime change is accepted and not written; NTFS keeps its own last-access time. A call that sets only the atime succeeds without a host write. mtime is unchanged. Without it, atime passes through as before.
- **The only writer** of `LastAccessTime` is `SetStat`; other time writes (metadata restore, own-write stamps) set the write time only.
- The sentry's cached atime may show the requested value until the inode is revalidated; nothing was added for it.

## Consequences
- **Everything on such a mount loses guest atime changes** (`touch -a`, `cp -p`, tar's atime). For podman-portable's store that is image files, and also container writable layers and named volumes.
- **It only delays loss.** A file unread for 7 days is still deleted by such a cleaner, and where NTFS last-access updates are off, reads do not refresh it. Keeping the data folder out of `%TEMP%` is the real protection (podman-portable warns about it).
- **A runsc without this ADR ignores the option** with a warning.

