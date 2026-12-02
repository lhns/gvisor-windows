# 0036. Handle parking is a per-mount option

- Status: Accepted (owner, 2026-12-02: store-only parking must be possible, the default is settled by numbers; parked on the share until then)
- Date: 2026-12-02
- Supersedes: in ADR 0032, that every host-folder mount parks handles
- Number: 0036, as assigned by the coordinator (0034 text-reloc, 0035 engine-exec-enomem, 0037 api-unix-forward).

## Context
- **What ADR 0032 does.** A host-folder mount keeps a file's handle open (parked) for about 1 s from its second read, write or sync within a second.
- **What that costs Windows programs.** While the guest uses a file at least once a second, and for about 1 s after, they cannot:
  - replace the file by rename (`MoveFileEx`, an editor's safe save; agent-workspace's launcher moves `shared\.launch\<id>\last-harness` onto `shared\.last-harness`);
  - open it exclusively.
- **Store and share differ.**
  - The engine's store (`/var/lib/containers`) is used only by the engine, and it is where databases and layers write; that is where parking pays (results 3f).
  - The share is the folder users and their tools edit from Windows.
- **Both are mounts of one engine,** so a process-wide switch cannot treat them differently.

## Decision
- **Mount option `park-handles=on|off`** on host-folder mounts, beside `owner=`, `file-mode=` and `dir-mode=`.
  - With `off`, every read, write and sync of the mount opens a handle of its own and closes it at once, as before ADR 0032 (`openUncached`). Nothing is parked.
  - The data-sync flush for fdatasync (ADR 0032) stays on either way, since it holds no handle.
- **Default `on`** for every mount: the store as before, and the share for now (the owner's current choice).
- **podman-portable** passes `park-handles=off` on the share bind when the share's handles are set to short (`--share-handles short`). It records that choice beside `--share`, so auto-start and upgrade keep it.
- **Settling the share's default.** The owner decides from the share workloads with parking on and off: agent-workspace's launcher move onto `shared\.last-harness`, and the node and sqlite workloads (results 3f, node `fs-handles-on-shares-decision`).

## Consequences
- **A share mounted with `park-handles=off`:**
  - Windows programs can replace and exclusively open its files as before ADR 0032;
  - its write + sync loops pay an open and a close per call again, and an fsync there commits a write-time change again (results 3b: 1.0x to 1.2x a plain flush in CI, 2.1x to 2.3x on the dev VM).
- **The store keeps parking,** and with it the 3f gains: fdatasync at about 0.5x a plain flush, and pgbench -i at half the time.
- **A runsc older than this ADR ignores the option** with a warning ("ignoring unknown mount option") and parks anyway. A podman-portable that sets it therefore needs a runsc that has it.
- **Tests:** `TestNoParkHandles` checks that nothing is parked and that a Windows replace works while the guest reads every 100 ms. The ADR 0032 tests cover the default.
