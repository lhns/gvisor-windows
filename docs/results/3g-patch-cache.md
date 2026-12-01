# 3g: keeping patch results across starts

Verdict: abandoned. In the rewrite modes, patching is 1.2 to 2.1 s (summed over threads) of every postgres start, and keeping more of it does not make it cheaper: with an unbounded in-memory cache (no reset, no eviction) a steady start still spent the same time (1.13 to 1.33 s against 1.15 to 1.25 s), because about 510 texts per start are relocated and a relocation costs as much as a patch (about 2.1 ms). A cache on disk would hit those texts at other bases too, so it would save only part of the engine's own start (at most about 1.4 s summed) and nothing of the first start after a pull, whose bytes were never seen.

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

- With nothing dropped, rewrite-fxsave turns about 400 misses per start into relocations and gains nothing: a relocated text costs 2.1 to 2.5 ms (`relocSnap` rebuilds every map of the state and the text gets a fixed-up copy), a first-time patch about 1.8 ms, a same-base hit 0.3 to 0.55 ms. The heap grows by about 1.5 GB.
- Native gains about 80 ms of summed text time per start for 200 MB more heap; the wall time does not show it.
- The accounting fix alone: a steady start's text time against the engine start's went from 0.27 to 0.22 (native) and stayed at 0.83 to 0.87 (rewrite-fxsave), with up to about 100 MB more heap in the rewrite modes. It is dropped (`patch-cache` head), as it buys nothing measurable and costs memory that lever B wants back.

## Why a cache on disk was not built

- An entry loaded from disk is a same-base hit only where the text lands at the same place: the engine's static Go programs. Everything in the mmap area and every PIE lands elsewhere in every exec, so it would be a relocation, which in the rewrite modes costs as much as patching.
- The engine's own start patches 167 texts for 1.3 to 1.6 s summed (rewrite-fxsave; native 0.9 s): the upper bound of what a disk cache could save there, and less in wall time (texts are patched in parallel).
- The first start after a pull runs bytes never seen, so a content-keyed cache is empty there. That row's excess over the steady start (about 4 s in 3d) is mostly not patching: the first start's text time is only 0.6 to 1.1 s above a steady start's.
- The cache is keyed by the history of the address space, which mixes in a process-local serial: a disk format would need a content-addressed history and a serialised patch state (sections, stub area, every map), all correctness-critical.

## What would pay instead

With the default bounds a steady rewrite-fxsave start patches about 920 texts again (about 1 s) and relocates about 110 (about 0.2 s); keeping every state turns about 400 of those patches into relocations at the same price. So a cheap relocation is what would let a kept state pay: relocating only what a region move changes instead of rebuilding every map, and not copying the whole stub area into each state (which is also what makes the states big). That is a new node, not this one.

## Gates on the branch head (diagnostics only)

- `windows-platform` 46669267092, `windows-sentry-guests` 46669308990, `windows-runsc` 46669357076, `podman-windows` (native, rewrite, rewrite-fxsave) 46669423990: all green on `30a22373d` (the code of the head).
- appspeed [46674219701](https://github.com/lhns/gvisor-windows/actions/runs/46674219701): `stage2-check.py` 0 FAIL. CPU-loop ratio over Linux runsc 0.85x (native), 1.05x (rewrite), 1.07x (rewrite-fxsave). Postgres time-to-ready raw: first starts after the pull 2.08x, 2.51x, 2.78x; steady 2.11x, 2.49x, 2.47x.
- The accounting fix (dropped) was green too on `6e21efb8c`: 46658569165, 46658613327, 46658675673, 46658712104.
