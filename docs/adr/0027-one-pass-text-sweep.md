# 0027. One-pass text sweep: sites and a target bitmap

- Status: Accepted
- Date: 2026-11-29
- Refines: ADR 0012 (eager scan), the draft in docs/results/1v-engine-memory.md

## Context
`scanText` decoded the whole text into a list of instructions (about 48 bytes each, some 14 bytes per byte of code) to find the syscall and `%fs` sites, their 3 neighbours on each side and which instructions are branch targets. When the Podman engine starts, several large programs are decoded at once; the lists were most of `runsc.exe`'s peak of about 770 MB working set (docs/results/1v-engine-memory.md).

## Decision
- One pass over the text keeps a ring of the last 7 instructions, a bitmap of branch targets (one bit per byte, set atomically) and the sites with their windows. Target flags are read from the bitmap once every chunk is done.
- The text is still swept in chunks on several goroutines. A chunk after the first emits sites and targets only from its 64th instruction on and keeps the 67 before; the join decodes serially from the end of the previous chunk until it meets one of those, and makes the sites and targets of that stretch. A chunk that does not meet it within its head sends the whole text through the serial sweep (exact, slower, not seen in practice).
- The decisions are those of the old sweep: `TestScanDifferential` compares both over the engine's podman, python3, libpython and libc, busybox, netavark and random bytes, with many short chunks, with heads too short to join and serially; the old sweep lives on in the test as the oracle.
- `splitFSAt` decodes from the scan's last instruction end 15 bytes before the end instead of a second decode of the whole piece.

## Consequences
- The transient memory of a scan is 1/8 of the code size plus the sites, instead of about 14 times the code size.
- The join is correctness-critical: a missed site breaks a program. The differential test is the guard; a change to the sweep must keep it green on real binaries.
