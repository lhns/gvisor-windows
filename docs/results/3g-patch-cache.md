# 3g: keeping patch results across starts

Verdict: abandoned for postgres starts. In the rewrite modes, patching is 1.2 to 2.1 s (summed over threads) of every postgres start, and keeping more of it does not make it cheaper: with an unbounded in-memory cache (no reset, no eviction) a steady start still spent the same time (1128 to 1355 ms against 1153 to 1252 ms), because every text of 64 KiB and up (about 510 per start) is then relocated, and in rewrite-fxsave a relocation (2.28 ms each) costs as much as a first-time patch of such a text (2.20 ms). A cache on disk would meet the same relocation for every text that lands elsewhere, and is empty for the first start after a pull; for the engine's own start (71 large texts, 1.2 to 1.5 s summed in rewrite-fxsave, 0.9 s natively) it was not built for its cost and risk, which is the owner's call.

Node: `platform-patch-cache`. Branch `patch-cache`: the diagnostics below are kept, the accounting fix is not.

## What was measured

Job `pgstart` of `windows-profile` with `ProfFirst=1`: the first engine pulls postgres:16 and starts it 7 times, a restarted engine starts it 7 more times, and a memdump after each start gives that start's platform counters (`winstub text:` keys, summed over threads, not wall time).

New diagnostics (kept on the branch):
- `winstub text lookup:` keys split each miss of the patched-text cache into a root miss (empty history, after a history, other bytes under the key) and a miss after a miss of the same history (the history then holds a fresh serial, so everything after it misses too).
- `winstub text cache:` keys count resets (state bytes over the bound) and evicted seen-once entries; the memdump prints a `winstub text cache:` line with the entries, bytes, resets, evictions and hits.
- The `winstub text:` keys carry the size class (under 64 KiB, or 64 KiB and up: only the latter can be relocated).
- `WINSTUB_TEXTCACHE_MB` and `WINSTUB_TEXTLIGHT_MB` set the two bounds (default 128 and 32); pgstart takes `TextCacheMB=` and `TextLightMB=`.

## Runs

| run | head | what |
|---|---|---|
| [46652738334](https://github.com/lhns/gvisor-windows/actions/runs/46652738334) | `eaaf66f4e` | counters only (baseline) |
| [46656500667](https://github.com/lhns/gvisor-windows/actions/runs/46656500667) | `6e21efb8c` | the accounting fix |
| [46662457946](https://github.com/lhns/gvisor-windows/actions/runs/46662457946) | `399e781df` | default bounds against 4096 MB bounds, on one runner |

The runners differed a lot in speed between dispatches (the same 225 text maps of the engine's start cost 1.3 to 2.5 s summed in rewrite-fxsave), so only arms of one dispatch are compared on time. Across dispatches the ratio of a steady start's text time to the engine start's is used.

## Where the cache missed (baseline, rewrite-fxsave)

Per steady start: about 5 resets of the whole cache, about 220 seen-once entries evicted, about 50 root misses and about 530 misses after a miss. Each state entry counted every text section of its address space so far, although the sections are shared with the earlier entries, so the bound was reached about 5 times per container start. That was a real accounting bug (`TestTextCacheBytes`, failing in [46654529092](https://github.com/lhns/gvisor-windows/actions/runs/46654529092): 152 pages counted for 16 one-page texts).

## The fix and the ceiling

Counting each section once (`6e21efb8c`) cut native resets from 39 to 7 and doubled the hits. In rewrite-fxsave it did not stop the resets (about 5 per start): a state there is about 2.8 MB, mostly the copied stub area, and that memory is real.

Run 46662457946, steady starts (runs 3 to 7), per start:

| arm | text time, summed | relocated texts | state bytes | Go heap in use | working set | pg time-to-ready (prof session) | CPU loop |
|---|---|---|---|---|---|---|---|
| native, default bounds (with the fix) | 187 to 216 ms | 201 | 120 MB | 229 to 399 MB | 0.61 to 0.80 GB | 2.78 to 3.02 s | 6.4 to 8.1 s |
| native, 4096 MB | 118 to 126 ms | 512 | 330 MB | 409 to 633 MB | 0.84 to 0.99 GB | 2.79 to 3.14 s | 6.5 to 7.2 s |
| rewrite-fxsave, default bounds (with the fix) | 1153 to 1252 ms | 105 to 128 | up to 134 MB, 4 to 5 resets | 272 to 573 MB | 1.05 to 1.20 GB | 3.80 to 3.99 s | 7.5 to 8.2 s |
| rewrite-fxsave, 4096 MB | 1128 to 1355 ms | 508 to 512 | 1257 to 1284 MB, no reset | 1.16 to 2.10 GB | 2.39 to 2.66 GB | 4.01 to 4.29 s | 7.6 to 7.8 s |

- Per class, rewrite-fxsave steady start (restart session, runs 3 to 7 of 46662457946), texts of 64 KiB and up:

  | arm | first time | second time (kept) | relocated | same-base hit |
  |---|---|---|---|---|
  | default bounds | 265 at 2.20 ms | 105 at 2.94 ms | 114 at 1.73 ms | 34 at 0.34 ms |
  | 4096 MB | 0 | 0 | 511 at 2.28 ms | 6 at 0.05 ms |

  Texts under 64 KiB cost 0.1 to 0.3 ms each in either arm (about 100 ms per start). With nothing dropped, every large text is relocated, and the relocation costs as much as patching it (`relocSnap` rebuilds every map of the state and the text gets a fixed-up copy). Same-base hits nearly vanish: an entry keeps the bases of the address space that made it, and execs land at random bases. The heap grows by about 1.5 GB.
- Natively the same comparison is 148 first-time at 0.57 ms, 71 kept at 0.61 ms and 201 relocated at 0.13 ms against 512 relocated at 0.18 ms: relocation is cheap there, so the native arm gains.
- Native gains about 80 ms of summed text time per start for 200 MB more heap; the wall time does not show it.
- The accounting fix alone: a steady start's text time against the engine start's went from 0.27 to 0.22 (native) and stayed at 0.83 to 0.87 (rewrite-fxsave). The heap in use overlaps between the runs. It is dropped (`patch-cache` head, the fix stays at `6e21efb8c`), as it buys nothing measurable in the rewrite modes.

## Why a cache on disk was not built

- An entry loaded from disk is a same-base hit only where the text lands at the same place: the engine's static Go programs. Everything in the mmap area and every PIE lands elsewhere in every exec, so it would be a relocation, which in the rewrite modes costs as much as patching.
- The engine's own start patches 71 texts of 64 KiB and up for the first time at 17 to 21 ms each (1.2 to 1.5 s summed in rewrite-fxsave, 0.9 s natively; the engine's start is about 4 s, results 1w). These are mostly the engine's static Go programs, which land at the same address, so a disk cache could turn them into same-base hits (0.1 to 0.3 ms): the upper bound of the saving, less in wall time (texts are patched in parallel). Not built: a correctness-critical serialised state for one engine start; the owner's call.
- The first start after a pull runs bytes never seen, so a content-keyed cache is empty there. That row's excess over the steady start (about 4 s in 3d) is mostly not patching: the first start's text time is only 0.6 to 1.1 s above a steady start's.
- The cache is keyed by the history of the address space, which mixes in a process-local serial: a disk format would need a content-addressed history and a serialised patch state (sections, stub area, every map), all correctness-critical.

## What would pay instead

With the default bounds a steady rewrite-fxsave start spends about 0.9 s patching large texts again and 0.2 s relocating; keeping every state turns those patches into relocations at the same price. So a cheap relocation is what would let a kept state pay: relocating only what a region move changes instead of rebuilding every map, and not copying the whole stub area into each state (which is also what makes the states big). That is a new node, not this one.

## Gates on the branch head (diagnostics only)

- `windows-platform` 46669267092, `windows-sentry-guests` 46669308990, `windows-runsc` 46669357076, `podman-windows` (native, rewrite, rewrite-fxsave) 46669423990: all green on `30a22373d` (the code of the head).
- appspeed [46674219701](https://github.com/lhns/gvisor-windows/actions/runs/46674219701): `stage2-check.py` 0 FAIL. CPU-loop ratio over Linux runsc 0.85x (native), 1.05x (rewrite), 1.07x (rewrite-fxsave). Postgres time-to-ready raw: first starts after the pull 2.08x, 2.51x, 2.78x; steady 2.11x, 2.49x, 2.47x.
- The accounting fix (dropped) was green too on `6e21efb8c`: 46658569165, 46658613327, 46658675673, 46658712104.

## Unwatched store (lever C): not built

Verdict: mounting the engine's store without the watch would save at most about 1.4% of a postgres start, so it is not built.

`start-engine.ps1` mounts `/var/lib/containers` with `cache=watched` for its write-through semantics (data on disk if the engine is killed hard; results 2t rejected the write-back `cache=exclusive`), not to see changes made from Windows. In the rewrite-fxsave pgstart run (main7 minus main6), `noteOwnWrite` cost about 76 ms summed per postgres start (6077 writes) of a 5.4 s start; the watch's event dispatch about 0.4 s per whole session. The fsync-flush branch removes the per-write time set anyway.
