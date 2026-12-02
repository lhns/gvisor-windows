# 3i: cheap re-placing of patched text

Verdict: mixed. In the rewrite modes a relocated patch of a large text now costs 1.2 ms instead of 3.37 ms, and a steady postgres start spends 1.0 to 1.15 s on patching instead of 1.83 s (0.66 to 0.70 s with a 512 MB bound, at about 500 MB more working set). The first starts after a pull are held by host flushes, not patching, and do not move.

Node: `platform-cheap-text-relocation`. Branch `text-reloc`. ADR 0034 (accepted by the owner, 2026-12-02).

## Where the time went (before)

Run [46714044598](https://github.com/lhns/gvisor-windows/actions/runs/46714044598), job `pgstart` with `ProfFirst=1`, head `d9e978148` (phase counters on the 3g code plus the accounting fix). The counters are summed over threads, per postgres start (consecutive memdumps).

Per relocated patch of a text of 64 KiB and up, unbounded cache (`TextCacheMB=4096`), steady start (512 relocations per start):

| | rewrite-fxsave | native |
|---|---|---|
| relocated patch, whole | 3.37 ms | 0.28 ms |
| rebuild the maps of the state (`relocSnap`) | 2.06 ms | 0.05 ms |
| area pieces and text fixes (`relocSnap`) | 0.35 ms | 0.01 ms |
| apply: clone the maps | 0.35 ms | 0.01 ms |
| apply: write the stub area | 0.08 ms | 0.00 ms |
| apply: map texts | 0.43 ms | 0.13 ms |
| state size: map entries | about 49,000 | about 1,200 |
| state size: stub area | 0.92 MB | 0.02 MB |

- What the rewrite path does that native does not: the %fs veneers make the state about 40 times bigger, and a relocation rebuilds and then clones every map of it. It does so for everything mapped before the piece in that exec, not for the piece.
- Each relocation also maps about two texts: the new one, and a small piece (under 64 KiB) that was patched fresh, which the next state then replaces.
- No re-scanning or re-patching is involved, and no protection changes. Section and view creation (`fixedCopy` and `replaceText`) is 0.4 to 0.6 ms of the 3.37 ms.

Text time per start (summed), with the wall time of each start (ProfFirst session, runs 1 to 7):

| arm | start 1 | start 2 | start 3 | steady (4 to 7) | wall, starts 1 to 7 (s) |
|---|---|---|---|---|---|
| native, 4096 MB | 1286 ms | 245 ms | 189 ms | 182 to 194 ms | 17.90 7.37 6.88 6.94 6.85 6.74 6.73 |
| rewrite-fxsave, default bounds | 3203 ms | 1945 ms | 1828 ms | 1827 to 1862 ms | 13.14 12.67 8.69 8.91 8.63 8.30 8.68 |
| rewrite-fxsave, 4096 MB | 3330 ms | 2306 ms | 2100 ms | 1820 to 1906 ms | 15.34 9.89 9.17 8.66 8.14 8.32 8.72 |

- Does it show in wall time? Steady rewrite-fxsave text time is 1.6 to 1.7 s above native's. The steady wall time is 1.4 to 2.0 s above.
- With default bounds, rewrite-fxsave patched 570 large texts again in every steady start (first and second time). That cost 1.5 s, because the 2.8 MB states emptied the cache 31 times in 7 starts. With 4096 MB, every large text was relocated, at 1.7 to 2.0 s.

## The after-pull row

- Appspeed's postgres row "first starts after the pull" is the median of the first three starts in a fresh engine, in practice start 2.
- Native against rewrite, after the pull and steady:

  | run | native | rewrite | rewrite-fxsave |
  |---|---|---|---|
  | 46674219701 | 2.08x / 2.11x | 2.51x / 2.49x | 2.78x / 2.47x |
  | 46674172531 | 1.66x / 1.57x | 2.03x / 2.07x | 3.05x / 1.78x |
  | 46686869027 | 2.10x / 1.82x | 3.78x / 2.22x | 3.18x / 2.20x |

- In those runs native looks flat (after-pull over steady 0.99, 1.07, 1.13) and the rewrite modes do not (1.00 to 1.74).
- The counters say the excess is not patching. They compare start 2 with a steady start (run 6), all keys, summed over threads, ProfFirst session:

  | run, arm | start 2 minus steady, largest keys | text time, start 2 minus steady |
  |---|---|---|
  | 46714044598 (before), rewrite-fxsave | `FlushFileBuffers` +3667 ms, `CloseHandle` +349 ms | +102 ms |
  | 46743777921 (after), rewrite-fxsave | `FlushFileBuffers` +2133 ms, `WriteFile` +1133 ms | +141 ms |
  | 46743777921 (after), native | creating files (`openat 9p creat`) +969 ms, `FlushFileBuffers` +671 ms | +12 ms |

- The first starts after a pull wait on host file writes and flushes: initdb's, on a disk still busy from the pull. In run 46743777921 native shows it too (start 2: 9.21 s against 5.7 to 7.8 s steady).
- This node does not move that row. The host flush path belongs to node `fsync-flush` (results 3f).

## What changed

ADR 0034 (accepted by the owner, 2026-12-02): an entry of the patched-text cache keeps what its patch changed, not the whole patch state.

- **The journal** (`textdelta_windows.go`). While a piece is patched, a journal notes every map key written or deleted, every stub-area range (`areaWrite`, `fsPut`), every record added to or removed from relAt and the shared veneers, the %fs veneers added and the text views mapped or written (reseam, fixHead). At the end the delta takes their current values. This costs in proportion to the patch.
- **When the delta is kept.** It is kept at the first patch, so the second exec of a program already hits. The entries seen once without a state, and their bound `WINSTUB_TEXTLIGHT_MB`, are gone.
- **A hit.** A hit applies the delta to the address space's own maps, lists and area, with no clone of the state. At other bases, `relocSnap` moves only the delta. Pieces of every size are relocated (`relocMinLen` is gone).
- **Equal histories, equal states.**
  - A piece whose patch depends on its place puts the bases into the history before the lookup. That is a low piece out of rel32 reach of the stub area, or a high piece within it.
  - A refused hit is patched, and the history goes on with a new serial instead of the entry's.
  - A delta that would point into a shared veneer of the state before is not kept.
- **Accounting.** Each section is counted once (the fix of results 3g, `TestTextCacheBytes`).
- **Tests.** Every winstub test checks each delta against a full comparison of the state before and after the patch (`deltaCheck` in the harness).
  - `TestTextRelocateBinaries` maps the executable segments of python3, busybox, the loader, libc and libm (CI fetches them from Ubuntu) as an executable and its libraries. It then unmaps and maps the last one again. After every step, the relocated state and all text must equal a fresh patch at the new places, and a hit must write no more stub area than the fresh patch added.
  - On the old code that last check fails: [46720912245](https://github.com/lhns/gvisor-windows/actions/runs/46720912245), "step 2 (piece 2): the hit wrote 15808 bytes of the stub area, the fresh patch added 2896 (of 15808)". The states were equal up to that step (step 3 stopped on a test artifact, since fixed).

## Review fixes (after the measurements below)

An independent review found no wrong patch, but these, fixed on `4f58e774e`:

- **Failure order.** A hit merged the maps, lists and cursors before it wrote the stub area and mapped the text (so did the old `applySnap`). If one of those failed, the state described slots and veneers that were never written, and a later patch could reuse them. Now the area and text go first and the state is merged after. A failure in between ends the address space. `TestTextHitFault` injects a failure at each step.
- **Refused hits.** A refused hit is patched again and stored next to the entry it refused. The lookup used to take the first entry with equal bytes, so the new entry never served, and every repeat added one. The lookup now prefers an entry made at the bases it wants, keeps at most 4 with the same bytes under one key, and bumps only the candidates of equal length.
- **Accounting.** Each entry counts the sections it holds. Before, a section shared once counted nowhere after its first entry went. `TestTextCacheBytes` now also checks a lower bound and the count after resets.
- **Veneer holds.** A refused relocation gives up the shared veneers it took.
- **Whole-list scans per hit.**
  - The relocation scans the address space's relAt only for a piece that is already mapped (reseam), not on every hit.
  - Removals and deleted keys use sets.
  - The shared-veneer list is read only when the patch wrote into the shared veneer area.
- **ADR 0034.** A fixHead delta is taken at the same bases and refused only at other bases, which is what the code does. The ADR now says so, and also states how failures are handled.
- **Tests.**
  - Every hit is checked too: the state before plus the applied delta must give the state after.
  - The check now covers text views, all %fs veneer fields and all shared-veneer fields (slot, post, window).
  - `TestTextRelocateBinaries` compares a space that takes every piece unmoved with the one that patched, after every step. Its stub-area slack is 256 bytes instead of a page.
  - `TestTextFixHeadDelta` runs a real fixHead delta.
  - The check's area still stops at `gcommit`. Only tests set `gcur` past it.

## After

Run [46743777921](https://github.com/lhns/gvisor-windows/actions/runs/46743777921), head `464296ec4`. It ran on another runner than the before run. So the cost per patch and the summed text time are compared across runs; wall time only within one dispatch, between the 512 MB arm and the default arm.

Per patch, steady start (ProfFirst session, run 6):

| | rewrite-fxsave before (4096 MB, 46714044598) | rewrite-fxsave after (512 MB) | rewrite-fxsave after (default 128 MB) | native after |
|---|---|---|---|---|
| relocated, 64 KiB and up | 3.37 ms (512 per start) | 1.20 ms (512) | 1.23 ms (199) | 0.15 ms (186) |
| relocated, under 64 KiB | patched instead, 0.16 ms (638) | 0.10 ms (638) | 0.11 ms (247) | 0.03 ms (223) |
| same-base hit, 64 KiB and up | 0.12 ms (6) | 0.1 ms (6) | 0.52 ms (116, run 2) | 0.08 ms (112, run 2) |

Text time per start, summed:

| arm | start 1 | start 2 | start 3 | steady (4 to 7) | resets in 7 starts | wall, starts 1 to 7 (s) |
|---|---|---|---|---|---|---|
| native | 895 ms | 245 ms | 236 ms | 233 to 256 ms | 23 | 15.05 9.21 6.21 5.86 11.81 7.76 5.73 |
| rewrite | 2199 ms | 1290 ms | 1147 ms | 1113 to 1259 ms | 28 | 11.58 12.89 8.19 8.25 9.06 7.18 7.03 |
| rewrite-fxsave | 2069 ms | 1150 ms | 1079 ms | 1009 to 1146 ms | 28 | 12.66 10.97 7.96 7.87 6.66 7.64 8.25 |
| rewrite-fxsave, 512 MB | 1867 ms | 833 ms | 697 ms | 662 to 702 ms | 0 | 12.61 13.18 7.05 6.70 6.49 6.77 6.11 |

Before, for comparison: rewrite-fxsave with default bounds spent 3203, 1945 and 1828 ms in starts 1 to 3, and 1827 to 1862 ms steady.

- **Steady starts.** Text time fell from 1.83 s to 1.0 to 1.15 s with the default bound. With 512 MB, where nothing is dropped, it fell to 0.66 to 0.70 s. The gap to native's summed text time fell from 1.6 s to 0.8 s (default) and 0.45 s (512 MB).
- **The first starts.** A delta is kept at the first patch. So the second start after a pull takes the first start's patches, and so do later execs within the first start.
  - Start 2's text time fell from 1.95 s to 1.15 s (default) and 0.83 s (512 MB).
  - Start 1's fell from 3.2 s to 2.1 s.
  - Their wall time did not follow, because it is held by host flushes (above).
- **Native.** Native got slightly worse: 233 to 256 ms of text per steady start, against 187 to 216 ms in results 3g, with 23 resets in 7 starts against 7. Every entry now keeps its section, so the default bound fills sooner.
- **The default bound still empties the cache, about 4 times per start.** Every entry now keeps its section from the first patch. A postgres start makes about 390 entries of 474 MB. With 512 MB nothing is dropped, but the engine holds more memory (ProfFirst session after start 7):

  | arm | working set | Go heap in use | idle 30 s later |
  |---|---|---|---|
  | native, default | 734 MB | 176 MB | 460 MB |
  | rewrite-fxsave, default | 899 MB | 244 MB | 518 MB |
  | rewrite-fxsave, 512 MB | 1432 MB | 1023 MB | 896 MB |
  | rewrite-fxsave before, default (46714044598) | 1161 MB | 420 MB | |

  With the default bound the engine holds less than before: the deltas replaced 2.8 MB states. The bound undercounts the Go heap, though: the 512 MB arm counted 474 MB while heap in use rose by about 780 MB. The default stays at 128 MB. Raising it is a trade of about 0.4 s of summed patch time per postgres start against about 400 MB of working set, and that is the owner's call.
- **What a large relocation still costs in rewrite-fxsave** (CPU profile of the 512 MB arm): 1.2 ms against 0.15 ms natively. About half of it is building the relocated maps (`relocSnap`) and copying them into the address space (`applyDelta`), mostly the %fs slot cache. Another 0.12 ms is mapping the text's section. A relocation that writes the moved keys straight into the address space would save the intermediate maps. It is not built here (open point).

## Gates

- **Fail first.** `TestTextRelocateBinaries` on the old code: [46720912245](https://github.com/lhns/gvisor-windows/actions/runs/46720912245) (cost check fails, see above).
- **On `464296ec4`.** All green:
  - `windows-platform` [46743770508](https://github.com/lhns/gvisor-windows/actions/runs/46743770508) (all tests, three legs, every delta checked);
  - `windows-sentry-guests` [46745850757](https://github.com/lhns/gvisor-windows/actions/runs/46745850757);
  - `windows-runsc` [46745788740](https://github.com/lhns/gvisor-windows/actions/runs/46745788740);
  - `podman-windows` (native, rewrite, rewrite-fxsave) [46745809627](https://github.com/lhns/gvisor-windows/actions/runs/46745809627).
- **Reseam step.** The reseam step of `TestTextRelocateBinaries` and the fix of the removal check, on `ea4f58c65`: [46767358461](https://github.com/lhns/gvisor-windows/actions/runs/46767358461) (`only=TestTextRelocate`, three legs).
- **On `ea4f58c65`** (the code of the branch head). All green:
  - `windows-platform` [46768996103](https://github.com/lhns/gvisor-windows/actions/runs/46768996103);
  - `windows-sentry-guests` [46769024761](https://github.com/lhns/gvisor-windows/actions/runs/46769024761);
  - `windows-runsc` [46769068390](https://github.com/lhns/gvisor-windows/actions/runs/46769068390);
  - `podman-windows` (native, rewrite, rewrite-fxsave) [46769126781](https://github.com/lhns/gvisor-windows/actions/runs/46769126781).
- **Rebased onto `windows` `07bca100e` (`9c9e604d1`).** All green:
  - `windows-platform` [46773938355](https://github.com/lhns/gvisor-windows/actions/runs/46773938355). Its first attempt failed `TestFSRealWindows` (rewrite leg, 3 of 371 cases). Those cases are stores through %fs to an address below the guest range, in the stub's own memory; the result depends on what the stub has mapped there. The test passed in that leg in every earlier run of the branch, and on the rerun.
  - `windows-sentry-guests` [46773966384](https://github.com/lhns/gvisor-windows/actions/runs/46773966384);
  - `windows-runsc` [46773978477](https://github.com/lhns/gvisor-windows/actions/runs/46773978477);
  - `podman-windows` (native, rewrite, rewrite-fxsave) [46773999080](https://github.com/lhns/gvisor-windows/actions/runs/46773999080).
- **After the review fixes (`4f58e774e`).** All green:
  - `windows-platform` [46851067953](https://github.com/lhns/gvisor-windows/actions/runs/46851067953);
  - `windows-sentry-guests` [46851109521](https://github.com/lhns/gvisor-windows/actions/runs/46851109521);
  - `windows-runsc` [46851138630](https://github.com/lhns/gvisor-windows/actions/runs/46851138630);
  - `podman-windows` (native, rewrite, rewrite-fxsave) [46851190145](https://github.com/lhns/gvisor-windows/actions/runs/46851190145).
- **appspeed, run 46743777921 (head `464296ec4`).** `stage2-check.py` gives 4 FAIL, all postgres rows, native among them. The Windows runner was slow: its CPU loop was 1.61x (native), 1.90x (rewrite) and 1.86x (rewrite-fxsave) Linux runsc's, against 0.55x to 1.07x in the earlier runs.

  | postgres time-to-ready, x Linux runsc (raw / CPU-corrected) | native | rewrite | rewrite-fxsave |
  |---|---|---|---|
  | first starts after the pull | 3.04x / 1.88x FAIL | 4.72x / 2.49x FAIL | 3.00x / 1.61x |
  | steady | 2.51x / 1.56x | 3.11x / 1.64x FAIL | 3.13x / 1.68x FAIL |

- **appspeed, run [46769194285](https://github.com/lhns/gvisor-windows/actions/runs/46769194285) (head `e53012a75`, the code of `ea4f58c65`).** `stage2-check.py`: 0 FAIL. The CPU loop was 0.98x, 1.13x and 1.24x Linux runsc's. Against the before run [46674219701](https://github.com/lhns/gvisor-windows/actions/runs/46674219701) (3g head; CPU loop 0.85x, 1.05x, 1.07x):

  | postgres time-to-ready, x Linux runsc (raw / CPU-corrected) | native | rewrite | rewrite-fxsave |
  |---|---|---|---|
  | after the pull, before | 2.08x / 2.45x | 2.51x / 2.39x | 2.78x / 2.60x |
  | after the pull, after | 1.94x / 1.97x | 2.37x / 2.10x | 2.19x / 1.77x |
  | steady, before | 2.11x / 2.48x | 2.49x / 2.37x | 2.47x / 2.30x |
  | steady, after | 2.05x / 2.08x | 2.37x / 2.10x | 2.46x / 1.98x |

  The runners differ, and native moved by as much as the rewrite modes, so these rows show no gain of this node's own. They show that it stays within the limits.
- **appspeed after the review fixes**, run [46851229855](https://github.com/lhns/gvisor-windows/actions/runs/46851229855), head `4f58e774e`.
  - `stage2-check.py`: 0 FAIL. The CPU loop was 0.91x, 1.16x and 1.15x Linux runsc's.
  - Postgres time-to-ready, raw against Linux runsc:

    | | native | rewrite | rewrite-fxsave |
    |---|---|---|---|
    | after the pull | 1.91x | 2.21x | 2.22x |
    | steady | 1.83x | 2.13x | 2.22x |

  - The job is marked failed because the v0.3.0 release runsc (label `v030`, the first of the four runs) timed out (exit 124), with Java errors ("Could not find or load main class"). The branch's own three modes exited 0.
