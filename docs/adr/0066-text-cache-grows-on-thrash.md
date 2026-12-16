# 0066. The patched-text cache grows when large programs thrash it

- Status: Accepted (owner, 2026-12-16)
- Date: 2026-12-16
- Changes: the bound of the patched-text cache (`textcache_windows.go`, results 3zf; default 384 MB) becomes adaptive, large entries keep a digest of their original bytes instead of a copy once the cache has grown, and an option fixes the bound.

## Context
- ClickHouse is one 510 MB binary; its server start execs it 13 times (the image's entrypoint runs `clickhouse extract-from-config` 12 times first). The cache keeps each entry's original bytes and its patched text, about 600 MB for one process of it, so at 384 MB every exec wipes the cache and patches the whole text again, 7 to 8 s each (windows-profile 49778835808, native, runsc before ADR 0060):

  | bound | server cold / warm | `exec clickhouse-client` | wipes |
  |---|---|---|---|
  | 384 MB | 106 / 103 s | 8.4 to 8.7 s | each exec |
  | 2048 MB, originals kept | 15.8 / 14.2 s | 0.7 to 1.5 s | 0, 818 MB held |
  | 512 MB, large entries hashed (49834457090) | 24.2 / 10.5 s | 14.2 s after a wipe, then 1 s | 1, 455 MB held |
  | 768 MB, large entries hashed (49834457090) | 28.0 / 9.4 s | 0.96 s | 0, 529 to 531 MB held |

  Linux runsc: 0.5 to 0.9 s.
- Small programs fit: a `podman run` session keeps about 262 MB (results 3zf). The owner's decision of 2026-12-08 chose the smallest bound that stops wipes there; it stays the default.
- Not every wipe is thrash: each .NET start adds about 2,000 entries (about 30 MB) that are never reused (a root miss early in each start, `dn-base` 377 of 384 MB after five starts). They are the same bytes under new history keys, so a bigger bound only postpones that wipe.
- Hashing every large piece at every lookup costs: ClickHouse hashed 7.7 GB per cold and 4.0 GB per warm server start, 315 to 360 MB per exec; SHA-256 ran at 1.2 GB/s on the CI runner (SHA-NI), so about 3 s of a 9.4 s warm start, and about 40 s on a CPU without SHA instructions (13 to 18 ms per 1.5 MB on the development VM). The cache is shared by every container of the engine, so the comparison must stay collision resistant: a planted collision would map one container's patched text into another.

## Decision
- Growth on thrash. Between two wipes the cache sums the distinct content it stored: an entry's original bytes count once, under a seeded 64-bit fingerprint of them (a statistic only; equality still compares bytes or a SHA-256). A wipe whose distinct content since the previous wipe exceeds the bound is thrash: the bound becomes 1.25 times that content, at most the cap, and large entries switch to digests. A wipe of repeated content (the .NET case) does not grow it.
- Cap: min(1 GiB, 10 % of physical memory). No growth while the system's available memory is below 15 % of physical memory (`GlobalMemoryStatusEx`).
- Shrink on memory pressure: when available memory falls below that line (checked at each store and every 30 s while the cache is above 384 MB), the cache is wiped back to the default bound.
- Shrink after 30 minutes without a lookup or a store (owner, 2026-12-16): the memory of a large program that ran once comes back without pressure. A running server makes no lookups, so this also shrinks under a long-running ClickHouse; the price is one full patch (and one growth) at its next exec after the idle period, about 8 to 14 s, accepted. Shorter periods would hit interactive use (a `podman exec` every few minutes).
- Digests: once the bound has grown, an entry of a piece of 1 MiB and more keeps the SHA-256 of its original bytes instead of a copy (1 MiB chunks hashed on all CPUs, then a digest of the chunk digests and the length), computed outside the cache's lock. The growth target and the idle hint (below) count in these held units.
- Digest memo (owner, 2026-12-16; a step after the bound): the digest of a piece is computed once per unchanged source. Key: (content ID, generation, file offset, length). The content ID is a 64-bit number given to each gofer `inode` with a Sentry-owned page cache (`SentryOwnedContent`, Windows host folders), never reused; nothing from stat, which the guest controls. Invariant: a digest is valid while the same cached pages stayed present and unwritten. The generation is a seqlock (odd while a change is in flight; the memo is refused on odd, and read before and after the content), bumped at every path that writes into or removes from the cache:
  - writes: `dentryReadWriter.WriteFromBlocks` (`MarkDirty`), `writeCache` (`RemoveRangeWith`), `fallocate` (`doAllocate`, through the size change);
  - size: `inode.updateSizeLocked` (any change, `Truncate`);
  - removal: `inode.Evict` (`Drop`), `InvalidateUnsavable`, the host change watch (`hostChange`) and `dropAllCaches` (`DropAll`);
  - writable mappings: `Translate` for write (`KeepDirty`), and while any writable shared mapping exists (`AddMapping`/`RemoveMapping` writable) the memo is off, bumped again when the last goes (guest stores through it reach the pages without the Sentry).
  Fills of gaps (`cache.Fill`) do not bump: a gap's content is read when it is mapped. The identity travels with each `MapFile` call of file-owned translations (not private copy-on-write pages) with its file offset. An overlay file maps through the overlay's dentry, which forwards to the current layer's file and switches at copy-up: it reports the wrapped file's identity, and copy-up bumps. Tests write through each path, a second hard link, a private write made executable, a copy-up while mapped, and a write racing the digest read, and expect the memo to miss.
- Override: `WINSTUB_TEXTCACHE_MB` (runsc environment; podman-portable passes its start option through) fixes the bound and turns growth off. `WINSTUB_TEXTCACHE_TEST_AVAIL_MB` makes the memory check read that value (the low-memory gate; runners are never low), `WINSTUB_TEXTCACHE_IDLE_S` sets the idle period (default 1800; the gate shortens it).

## Consequences
- Small programs keep today's cache exactly (384 MB, originals kept, no hashing); the merge speed gate and appmem at the default must not move.
- ClickHouse: one wipe at the first server start, then about 660 MB (1.25 times the measured 530 MB), within the cap on hosts with 6.6 GB and more; a smaller host caps lower and ClickHouse keeps wiping there (as today).
- Memory: up to the cap of private memory more for runsc.exe while a large program runs, returned under memory pressure, after 30 idle minutes, or at engine stop.
- The immutable-source identity is new plumbing from mm to the platform (`memmap.TextData`); a source it does not cover costs a chunked hash per lookup (CI: about 0.1 s per ClickHouse exec at 4 CPUs).
- Gate: ClickHouse settles at 768 MB or less with no wipe after the first growth; a mixed ClickHouse and .NET session; appmem at the default and after growth; the low-memory case through `WINSTUB_TEXTCACHE_TEST_AVAIL_MB` (no growth, shrink to 384 MB); the idle case through `WINSTUB_TEXTCACHE_IDLE_S` (back to 384 MB after the period, one re-patch at the next exec).
