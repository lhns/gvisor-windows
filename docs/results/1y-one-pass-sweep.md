# 1y: one-pass text sweep

Verdict: the sweep that keeps only sites, their windows and a target bitmap (ADR 0027) makes the same decisions as the old one on every text tested (the engine's podman, python3, libpython, libc, busybox, netavark, random bytes), and the engine's working-set peak while its first programs are decoded falls from 711 to 773 MB to 312 to 441 MB; the peak over the whole measured life is now 412 to 558 MB, set later by the pull and the first container.

Node: `platform-windows-streaming-text-decode`. Branch `scan-speed`. ADR 0027. Draft: docs/results/1v-engine-memory.md.

## Change (`pkg/sentry/platform/winstub/scan.go`)

- `step` decodes one instruction, with the rules the old `decodeRangeSafe` applied in its loop: CET lengths, `%fs` VEX, unknown encodings, one byte on where nothing decodes or the decoder panics. `decodeRange` is a loop over it.
- A `sink` takes instructions in order. It keeps the last 7 in a ring and makes a site of an instruction once 3 more have arrived (or the stream ends). It sets branch targets and the "after nop, ret or jmp" entries in a shared bitmap (atomic OR). It records the facts at the end of the range: the starts in the last 64 bytes, a lone `0x0f`, and where the last instruction ending at least 15 bytes before the end ends.
- Chunks as before (128 KiB minimum, one per CPU). A chunk after the first emits only from its 64th instruction on and keeps its first 67 instructions. It also decodes 3 instructions past its end for the windows of its last sites. `joinChunk` decodes serially from where the previous chunk's last emitted instruction ends until it meets a kept instruction, and runs that stretch and the head through a sink of its own. If they do not meet within the head, the whole text goes through one serial sink with a fresh bitmap.
- The windows' target flags are read from the bitmap at the end.
- `splitFSAt` decodes from the scan's `end15` instead of decoding the whole piece a second time. With a context prefix (`from > 0`) the old call used offsets relative to `from` against the absolute length; it now uses the absolute boundary.
- Removed: `decodeAll`, `decodeRangeSafe`, `TestDecodeAllMatchesSerial` (covered by the differential test). The old sweep is kept in `scanold_test.go` as the oracle.

## Differential test

`TestScanDifferential` (`scandiff_test.go`, any OS) compares the old and the new `scanText`: pairs, sites with all instruction fields, the target flags of their windows, `tailB`, `tail0f` and `end15`. It also compares `splitFSAt` on 14 pieces cut at the end of each text. Each text runs with the decoding starting at 0 and at 7, with and without `%fs` sites, in four configurations: the default, 8 workers with 4 KiB chunks (hundreds of joins), 8 workers with 4 KiB chunks and heads of 3 (joins fail and the serial path runs), and one worker. Texts: `WINSTUB_SCAN_BINARIES`, every executable segment of the files in it, plus the test binary and 1 MiB of random bytes. In `windows-fsscan` that is the engine image's podman, python3.15, libpython3.15, libc, libm, ld.so, bash, crun and conmon (copied from `quay.io/podman/stable:v6.2.0` at test time) and Ubuntu's libc, busybox, netavark and python3.14. Run 46210291839: all equal. The old sweep took 6.5 s over all texts, the new one 5.6 s (default configuration, 4-CPU runner).

## Memory

`windows-profile jobs=engine-memory`. Before: run 46210147680 on `windows` (e0b5f4420), dispatched the same hour. After: run 46210123416 on `scan-speed` (5f9070c82, which also has the 1x changes). `runsc.exe` working set / peak working set in MB:

| root, fs mode | started, before | started, after | first container, before | after | idle 30 s, before | after |
|---|---|---|---|---|---|---|
| erofs | 210 / 744 | 289 / 312 | 402 / 744 | 393 / 412 | 441 / 744 | 394 / 422 |
| erofs, rewrite | 388 / 773 | 243 / 441 | 471 / 773 | 464 / 484 | 525 / 773 | 534 / 558 |
| folder | 272 / 732 | 222 / 378 | 455 / 732 | 400 / 421 | 405 / 732 | 440 / 463 |
| folder-none | 225 / 711 | 223 / 383 | 468 / 711 | 432 / 455 | 438 / 711 | 412 / 464 |

The peak is no longer set by the start: it now comes from the image pull and the first container, about 100 to 150 MB above what the start reaches. Working set at the points themselves is unchanged within noise.

## Checks on the final code

| check | result |
|---|---|
| windows-fsscan (differential test on real binaries, scan tests on Linux) | green, run 46210291839 |
| windows-platform, all legs | green, run 46210321822; on the final code (ff26e850b): green, run 46211334347 |
| windows-runsc, all legs | green, run 46211336485 |
| windows-sentry-guests, all legs | green, run 46211338695 |
| podman-windows modes=native,rewrite,rewrite-fxsave runs=2 | green, all 10 steps in all 6 runs (FAILED_STEPS=0), run 46211345965 |

## Open

- Idle and first-container working set (0.4 to 0.5 GB) is free heap from the pull and container start (1v); untouched here.
- The join depends on decoding meeting the true stream within 61 instructions of a chunk start. Text full of data could miss it and fall back to the serial sweep: exact, but not parallel. No tested binary did.
