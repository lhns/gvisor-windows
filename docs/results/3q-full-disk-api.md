# 3q: the engine's API on a full volume

Verdict: on a volume filled to the last byte, the engine answers the same way as rootful Podman on Linux.

- `ps`, `inspect` and `logs` work.
- `create` gives ENOSPC.
- `info` fails with "database or disk is full", on Linux too.

The old "Podman on Linux keeps answering" came from the fill itself. The probe wrote 1 MiB blocks until the first ENOSPC, and the space left after that differs: ext4 kept 188 KB, NTFS 80 KB. That was enough for the few KB Podman writes on the next call. One earlier Windows run ended with less (inferred, not measured: its fill took 3 s, against 25 s in the run that answered).

Nothing in winhost writes where Linux would not. Keeping `info` alive at zero free space would need room reserved for the engine. That is a policy for the owner to decide (below), not a fix.

Node: `fs-full-disk-api-error`. Branch podman-portable `fs-defects-1` (probes only, no engine change).

## Why info fails, on Linux too

- When a container ends, Podman records its exit code in its sqlite database (`/var/lib/containers/storage/db.sql`, in the store).
- If that write fails, every later call that syncs container state tries it again: `info`, and with it the remote client's `version`. Each fails with `adding container <id> exit code 0: database or disk is full`, until space is freed.
- The original dead run (isolation run of 2026-12-02 13:18, artifact `iso-fill-windows-native`) shows exactly this. The fill container exited, and `Rolling back transaction to add exit code` followed.

## Runs

New probe rows in the fill group (podman-portable `ci/isolation-probes/probes.ps1`):

- `fill.share.api.ps`, `.version`, `.inspect` and `.logs`, on a container kept from before the fill;
- `info.fill.share.api.create`;
- the free space before the fill, after it and after the calls (`DETAIL info.fill.free`).

| run | fill | free after the fill (linux-podman / linux-engine / windows) | info | ps, inspect, logs | version | create |
|---|---|---|---|---|---|---|
| 47099623804 (3 rounds) | 1 MiB writes | 188416 / 512000 / 81920 | ok everywhere | ok | ok | ok |
| 47101464505 (2 rounds) | 1 MiB, then 4 KiB writes | 0 / 0 / 0 | fails everywhere | ok | ok on linux-podman, fails on ours | ENOSPC everywhere |

- **`version` differs** only because of the client. Ours is the remote client, whose `version` asks the server's info. The baseline's local client does not. It is listed as an accepted difference in `table.py`.
- **The probe now fills to zero** (`fillshare.sh` adds 4 KiB writes), so the row no longer depends on how much a file system leaves after one large write.

## Open

- **Decision for the owner: reserve room for the engine.** For `info` to keep working on a full share, the engine's own writes need room the containers cannot take. ext4's root-reserved blocks (5 % by default) are what Linux uses for this; the CI volume was made with `-m 0`.
  - A possible form: a host-folder mount option, `reserve=<bytes>`, on the share. An extending write there would give ENOSPC once the volume's free space would fall below the reserve. The store has no reserve, so it keeps the last bytes.
  - It would be a new mount option and a policy (how much, which mounts), so it needs an ADR. A full store (for example a named volume) would still behave as on Linux.
- **linux-engine (gVisor on Linux) did not recover** in either zero-free round: `fill.share.recover` failed after the fill files were deleted, and the store fill ran on a volume that was still full. Its engine log stops at the first ENOSPC; the log is on the full volume. With 1 MiB fills it recovered. Not investigated: it is the Linux engine, not the Windows host layer.
