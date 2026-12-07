# 3x: decoder resync at FDE starts, tables at piece edges, code patched when it first runs, host opens

Verdict: the decoder now restarts at function starts, and tables at the edge of a mapped piece keep their bytes (ADR 0046). Anonymous code, and files that do not separate code from data (UPX), are patched a page at a time when the page first runs, so pages that never run keep their bytes (ADR 0047). Host opens per unpacked file stay at 5.55, as the merged host-opens work left them, and handle parking does not change the unpack path. UPX-packed programs still die: their stub copies its own patched code and runs the copy. (Correction, results 3zd: wrong. The stub decompresses stage 2 from compressed bytes in its own page, which the page's patch had changed.)

Branch `platform-leftovers`, off `windows` at ffe1fac4be. Nodes `platform-fde-decoder-resync`, `platform-rx-anon-data-patched`, `fs-host-open-cost`, `platform-upx-anon-rx-segv`.

## 1. Restart at function starts and tables at piece edges (ADR 0046)
Open items of results 3n.

**Resync.** The end of each range no FDE covers is where the next function starts. The sweep now drops an instruction that runs over such an end and goes on there, in the chunked sweep, the serial join, the seam re-decode and the scan cache key.

**Piece edges.** A range that reaches the start or the end of its piece is cut there. The original bytes beyond the edge are used when the address space has them: the tail of the piece below, or the kept head of the piece above. A cut side still shorter than 128 bytes needs 1 odd instruction instead of 2 for a syscall, and none for an %fs instruction (a real one runs through the debugger). An %fs instruction split by the piece end in such a range is left as it is.

Tests (windows-platform):
- `TestFSUnsureResync`: two tables end in `48 b8`, which swallows a following `mov $39,%eax; syscall` and an %fs load. The test checks that the scan misses them without stops and finds them with them, that they are patched in two address spaces (the second from the text cache), and that they run.
- `TestFSUnsurePieceEdge`: a table across a page seam with sites 40 to 50 bytes either side and an %fs load split by the seam, both mapping orders, two address spaces each. The table stays byte-identical.
- `TestDataAround`, `TestScanStops`, `TestScanStopsChunks` (chunked sweep equals the serial one with stops in chunk heads and join stretches), `TestScanCacheStops`.

Fail first: windows-platform run 47295697887 on the tests with the fix switched off failed `TestFSUnsureResync` (the table generator found no table without the stops) in all three legs, `TestFSUnsurePieceEdge` in the rewrite legs (`the table changed in page 0 at 0xffc (0xcc, was 0x64)`: the split %fs got int3), and the unit tests. The piece-edge syscall sites of that test were already judged data by the old rule (2 odd instructions within 40 bytes); the lower bar is covered by `TestDataAround`.

The openssl known-answer test (results 3n) stays 20/20 in all three legs with textcmp 0 (`openssl: 20 rounds of 40 checks match`, windows-runsc 47362099068).

## 2. Code patched when it first runs (ADR 0047)
Node `platform-rx-anon-data-patched`. The owner rejected keeping the limit and asked for lazy patching.

- mm marks pmas of memory without a Mappable (`pma.anon`). elfdata marks ELF files with neither usable section headers nor PT_GNU_EH_FRAME (`TextData.Lazy`). Both go through `MapFileLazy`.
- winstub maps such memory, when it is executable without write, read-only. The first instruction fetch of a page is an access violation of kind 8. The debugger patches that page as any text piece (`mapText`), maps it read-execute and lets the thread run the fetch again. `WINSTUB_LAZYTEXT=0` turns this off.
- Tests: guest `jitdata rxpage` (required): a function on page 0, a blob of syscall and %fs patterns on page 1, both mprotected R-X. Page 0 runs, page 1 must keep its bytes. Fail first: windows-sentry-guests 47304173854, `rxpage: byte 32 of the blob is ff, not b8` in all legs; green after. `TestLazyAnonText`, `TestLazyFileText` (a file that is not the memory file, copied into a private section), `TestLazyELF` (the elfdata decision).
- `jitdata rx` (the blob in the page of the function that runs) stays a known failure: a page that runs is patched whole. `jit_glibc`'s jit1, a syscall from mprotect R-X anonymous memory, stays green.
- Cost: the javaprof PROFSTATS run 47335336443 counted no lazy fault for javac and jshell in any mode (HotSpot's code cache is RWX, ADR 0031). Same-runner A/B with lazy patching off (windows-profile 47321067671, native against `WINSTUB_LAZYANON=0`): java -version 0.30 / 0.32 s, javac 1.51 / 1.51, node `-e 0` 0.24 / 0.22, node 1e8 loop 1.43 / 1.45, jshell 3.15 / 3.20. The faults are not measurable, so the look-ahead to pages reached by direct jumps was not built. The node lazy-fault count is not measured: no workflow runs node under PROFSTATS.

## UPX (node `platform-upx-anon-rx-segv`)
From results 3w on branch `dr-spike` (runs 47331994003, 47337760090): a UPX 4 static program dies with SIGSEGV in every mode. Guest `hello_upx` (UPX 4.2.4 over `hello_glibc`) shows it in windows-sentry-guests.
- First cause, fixed: the file has two PT_LOADs, no section headers and no unwind information, and its R-X segment holds the compressed payload and, in its last page, the stub. The eager sweep patched six `0f 05` pairs in the payload (0x4b0363 to 0x4ed4c9; two of them as ud2), so the decompressed stub was corrupt (run 47353179175). Such a file is now lazy, and the payload is not touched.
- Second cause, open (correction, results 3zd: the cause below is wrong; there is no copy. The anonymous page is stage 2 decompressed from bytes of the stub page, one of whose `0f 05` pairs, at +0x616, had been patched, and in the rewrite modes three %fs look-alikes too): the stub page (0x4f3000) runs, so it is patched, its 6 syscalls becoming `e9 rel32` jumps to veneers. The stub then copies its own code with `rep movsq` into a new anonymous page, makes it R-X and runs it. The copy carries jumps relative to the old address and no syscall is left in it to patch, so it jumps into garbage (run 47356894764). The same happens on `windows`. `hello_upx` is a known case until patches copied by the guest are restored before a page is patched (the follow-up on the node).

## 3. Host opens (node `fs-host-open-cost`)
Branch `host-opens` is merged: it has no commit that `windows` lacks. `TestVFSHostOpensPerOp` (windows-fs, an unpack-shaped load through the VFS) on this branch, run 47362118661, both legs:

| operation | opens per call |
|--|--|
| lstat (missing) | 1.05 |
| create 0644 | 1 |
| write 32 KiB (each) | 1 |
| lchown, no change | 0 |
| chmod, no change | 0 |
| chmod 0755 | 2 |
| utimensat | 1 |
| stat | 0 |
| mkdir 0755 | 1.2 |
| rename of the layer | 5 |
| rename over a file | 7 |
| per unpacked file | 5.55 (plus 0.94 on the watch's goroutine) |

The same as results 2u's final column, and as `windows` at 4fc00e2f49 (run 47012741243). Handle parking (ADR 0032, 0036) parks a handle from the second use within a second, so the two writes of a new file still open once each; it does not supersede this work.

Host opens of a real workload are now counted under GVISOR_PROFSTATS by kind (`winhost NtCreateFile: by file ID`, `relative to a directory`, `metadata stream`, `absolute path`, `failed`). In windows-profile 47362159079 (pgstart, native, the engine that pulls the postgres image and starts it, `engine-154230.err`): 43,138 opens by file ID, 42,265 relative to a directory, 15,367 of the metadata stream and 77 by absolute path, 100,847 in all (12,054 of them found nothing), against 60,758 guest `openat`/`openat2`, 139,290 `write`, 21,620 `pwrite64`/`pwritev` and 7,490 syncs. That is 1.7 host opens per guest open. The repeat round (`pg-native-r2`) counts the same within 0.1%, and the rewrite legs are within 0.2%.

The development VM measurement the node asked for is still impossible: no engine starts there while Defender blocks the stub (node `platform-stub-blocked-by-defender`). It moves there. The cuts results 2u lists as open (the lookup of a missing name, the watch's opens by path, rename over a file) remain candidates.

## Gates (head efb65d4be8)
| workflow | run | result |
|--|--|--|
| windows-platform (three legs) | 47362085619 | success |
| windows-sentry-guests (`jitdata rxpage ok` and `jit1 ok` in all legs; `jitdata_rx` and `hello_upx` known) | 47362091984 | success |
| windows-runsc (openssl 20/20 in all legs) | 47362099068 | success |
| windows-fs | 47362118661 | success |
| podman-windows, native, rewrite, rewrite-fxsave, `java=true` | 47362126989 | success |
| windows-profile, appspeed and pgstart | 47362159079 | stage2-check 3 FAIL, all "postgres time-to-ready, steady" |

The three FAIL rows are the ones the release speed run on `windows` fails too (47337308687, ff363b9b1f: rewrite 8.52 s and rewrite-fxsave 8.28 s; native 7.01 s passed there). Here native 7.22 s, rewrite 8.45 s and rewrite-fxsave 8.45 s. The same run has columns with this branch's rules off (`WINSTUB_FDERULE=0`, `WINSTUB_LAZYTEXT=0`): native 6.98 s and rewrite 8.06 s, on the same runner, within run-to-run noise (the first starts after the pull are 8.21 s native against 10.28 s with the rules off). CPU-corrected, all three are 2.5x to 2.6x, inside the 3x bar. The lazy-page key is absent from every engine's PROFSTATS in pgstart: Go binaries, the engine among them, stay eagerly patched.

## Open
- Patches copied by the guest (UPX): restore them before a lazy page is patched, with records rebuilt for pieces that come from the text cache. Next item.
- A `0f 05` pair split across a piece seam inside a table is still patched. FDE starts after gaps elfdata drops are no boundaries.
- Data in a page that also runs code is patched (`jitdata rx`).
- Node lazy-fault count.
