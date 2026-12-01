# 0034. The patched-text cache keeps what one patch changed

- Status: Proposed
- Date: 2026-12-01
- Refines: ADR 0022 (what an entry of the patched-text cache keeps), ADR 0024 (what is relocated, and when)

## Context
- An entry of the patched-text cache keeps the whole patch state of the address space after its patch (`patchSnap`): every map, the used stub area and every text section so far. A hit applies the whole state again. A hit at other bases first relocates the whole state (`relocSnap`), then applies it. The state is kept only at the second patch of the same bytes after the same history.
- The rewrite modes have large states, because of the %fs veneers. Run 46714044598 (rewrite-fxsave, unbounded cache, steady postgres start) had about 49,000 map entries and 0.9 MB of stub area per state. Each of the 512 relocated patches cost 3.37 ms:
  - rebuilding the maps: 2.06 ms;
  - area and texts: 0.35 ms;
  - applying: 0.87 ms.

  Natively the same relocations cost 0.28 ms each.
- The cost grows with everything mapped before the piece in its exec, not with the piece.
- Text time per steady start was 1.83 s in rewrite-fxsave and 0.19 s natively. The wall-time gap between the two modes is about the same (8.3 to 8.9 s against 6.7 to 6.9 s).
- Of the first starts after a pull, start 1 patches everything for the first time, and start 2 patches everything a second time to keep the states. Only start 3 takes them.
- Results 3g: with an unbounded cache, a relocation cost as much as a fresh patch. The states, 2.8 MB each, emptied the default-bound cache about 5 times per start.
- An address space only takes an entry when its history equals the entry's history before the patch (ADR 0022). Its patch state then already equals the state before that patch, moved by the region deltas (ADR 0024). Only what the patch changed is missing.

## Decision
- **The entry.** An entry keeps the difference its patch made, the delta:
  - the cursors after the patch;
  - the map keys the patch wrote or deleted, with their values after it;
  - the stub-area bytes it wrote;
  - the records it added to absAt, relAt and the shared veneers, and the ones it removed from them;
  - the text views it mapped or wrote: the new piece, and a reseamed piece above.
- **The journal.** While a piece is patched, a journal records each of these writes at the place where it is made. Each map write, `areaWrite`/`fsPut` and `writeText` notes its key or range. At the end, the delta takes the current values. This costs in proportion to the patch, so the delta is kept at the **first** patch: the light entries without a state, and their bound `WINSTUB_TEXTLIGHT_MB`, go.
- **A hit.** A hit applies the delta on top of the address space's own state. At other bases it first relocates the delta by the rules of ADR 0024, applied to the delta only. The rel32 fields of a written text come from all relAt records in its range. Pieces of every size are relocated (`relocMinLen` goes).
- **Equal histories still mean equal states**, now by construction, since a hit no longer overwrites the whole state:
  - A piece whose patch depends on its place puts the bases into the history before the lookup (`pinBases`), as a piece across both regions already does. That is a low piece out of rel32 reach of the stub area, or a high piece within reach of it.
  - When a hit cannot be taken, the piece is patched and the history goes on with a new serial, not the entry's history. The reasons are: the regions differ, the delta is from a patch that ran fixHead, or the shared veneer area is full.
  - A delta that cannot be described is not kept, and the history forks the same way. That covers a write into, or a jump or restart address into, a shared veneer of the state before. Shared veneer addresses come from the platform-wide registry, not from the history.
- **Checking the journal.** With `WINSTUB_DELTACHECK=1` (the tests), every delta is also compared with a full comparison of the state before and after the patch. A difference is counted.
- **Accounting.** A section is counted once, by the entry that first shares it (the accounting fix of results 3g).

## Consequences
- A hit, relocated or not, costs in proportion to the piece. An entry costs its bytes, its section and its own veneers, not a copy of the stub area.
- Measured in rewrite-fxsave (results 3i):
  - A large relocation costs 1.2 ms instead of 3.37 ms.
  - A steady postgres start spends 1.0 to 1.15 s on text instead of 1.83 s.
  - The engine's working set is 899 MB instead of 1161 MB.
  - Every entry now holds a section, so the default bound of 128 MB still empties about 4 times per start. 512 MB keeps everything: 0.66 to 0.70 s of text time, at 1.4 GB of working set.
- The second start after a pull takes the deltas of the first, and so do later execs within the first start. Their wall time is held mostly by host file flushes, not by patching (results 3i).
- Every write of the patch state during patching must be journaled. A missed write gives a wrong hit; the delta check in the tests is the guard. A new kind of patch record must also be relocated, as in ADR 0024.
- Stale absAt records, in shared veneers given up and reused, are no longer moved: only the records a delta adds are.
- `TestTextRelocate`, `TestTextRelocateOntoAnother` and the new `TestTextRelocateBinaries` check that a relocated state and its texts equal a fresh patch at the new places. The new test runs over real binaries, after every step. A cost test checks that a hit writes no more stub area than its own patch did.
