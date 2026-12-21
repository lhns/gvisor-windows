# 0069. A text piece is its whole mapping

- Status: Accepted (owner, 2026-12-19)
- Date: 2026-12-18
- Changes: an executable mapping with text data reaches the platform as one piece, its whole range, instead of one piece per pma (page-cache segment).

## Context

The patched-text cache (ADR 0034, 0066, 0067) keys a patch on the piece of code the platform is handed and on the history of the pieces before it. A piece is one `MapFileText` call, and today that is one pma: mm maps pma by pma, and a pma is one page-cache segment of the file (gofer `Translate` returns one translation per cached segment that meets the faulting page). Segments are cut by whatever filled the cache before: earlier reads of the file, a non-fetch access to the code, other processes. That differs between engine starts, so a restart cuts a library's code differently from the start that stored it; the piece misses, and every later lookup of that process misses too (it is on a new history). ClickHouse then patches its 290 MB main text again (17 s) although the disk cache holds it (windows-profile 50325215416, 50341458209).

Measured causes (windows-profile 50389127507, profkeys on branch piece-ends): ClickHouse, session 1 cold start: 1552 fetches translated as several segments, 0 pmas of code made for a non-fetch access; restarts: 81 and 93 several-segment fetches, 0 non-fetch. .NET restart: 86 several-segment fetches and 179 non-fetch pmas of code. A cache already cut is the cause in both; a read before the first fetch adds to it in .NET.

## Decision

The platform is handed an executable, text-routed mapping (routeText) as one piece: its whole vma range, whatever pmas and cache segments make it up. mm gets the pmas of the whole range before it maps any of it, and passes their file ranges to the platform in one call (the platform's text mapper takes a list of file parts; winstub copies them into the piece's buffer, as it copies one range today). The key is unchanged: the piece's range, relative to its region's base.

- A private (copy-on-write broken) page inside the range is a part like the others, from its own page; the piece then carries no source (ADR 0066 memo off for it).
- Populate and commit effects map the whole piece too.
- Invalidating any part of a mapped piece (eviction, truncate, a COW break) unmaps the whole piece; the next fault maps it whole again.
- Only routeText changes; lazy, unpatched and plain mappings keep their pma-by-pma mapping.

## Consequences

- The same mapping of the same file is the same piece at every start, so a restart takes the stored chain (gate: 3 ClickHouse sessions with 2 restarts each, 0 "history, other range" root misses and about 0 MB written at a restart).
- A first fetch maps and patches the whole mapping, not one segment: more work at the first fault of a large library that runs little of its code. Gated by the merge speed gate and appmem (small-app starts not slower, not bigger).
- The order in which a process maps its libraries still shapes the history; differences there are not addressed.
- The platform interface (`platform.TextDataMapper`) changes; only winstub implements it.
- Measured (windows-profile 50397948040, branch piece-ends 4d7758d75): 3 ClickHouse sessions with 2 engine restarts each, disk cache on: 0 misses and 0 MB written at all 6 restarts (285 hits, 788 MB read each); restart cold start 9.3 to 15.9 s against warm 7.6 to 11.9 s and first cold 21.5 to 21.9 s. Merge speed gate PASS, 0 FAIL of 44. appmem (v0.7.0, disk cache on) against windows e6903c7f55: private after the app check 430 to 441 MB vs 580 to 649, idle 259 to 260 vs 350 to 369, start equal. Full ci 50399441148 green.
