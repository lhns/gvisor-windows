# 0068. A fast length path in the scan, deferring to x86asm for everything it does not model

- Status: Proposed (2026-12-21)
- Date: 2026-12-21
- Changes: the sweep of the scan (`sweep.go`, ADR 0027) decodes most instructions with a small table-driven length decoder instead of `x86asm`; `step` (`decode.go`) stays as it is and remains the reference.

## Context
- A first-time patch of a large text is almost all scan: ClickHouse's cold start, after ADR 0069, spends 14.7 of 15.9 s of first-time patching in the scan (appstart 50819175392, native), and the CPU profile puts about three quarters of the scan in `x86asm.decode1` (50258587520). The disk cache (ADR 0067) removes this from later starts, not from the first start of each binary.
- The sweep only needs, of most instructions, the length, a rel branch's target and whether it is a nop, a ret or an unconditional jump. `x86asm` decodes full operands.
- A conservative decoder covers 91 to 96 % of the bytes of the target binaries (fsscan -fastcov, 50817476223 and 50819168671: ClickHouse 91.5 %, libcoreclr 93.7 %, node 92.2 %, libjvm 93.8 %, libc 85 %, libm 55 %); the rest falls back.

## Decision
- **Reference:** `step` is unchanged and stays the only decoder of `insnLen`, the flow walk (`walk.go`), `splitFSAt`, `fsFault` and the planners. The fast path has its own entry point, used only by the sweep (`sweepChunk`, `joinChunk`).
- **Conservative:** the fast path accepts only an opcode-keyed whitelist: an optional REX byte, then a one-byte opcode or a `0f` two-byte opcode outside `0f 38`/`0f 3a`, with no other prefix byte anywhere (a prefix after REX falls back too); never `0f 05`, never a byte that could start an %fs or segment prefix; nothing within 15 bytes of the end of the code. Everything else, and anything the whitelist does not list, goes to `step`.
- **Equivalence:** for every instruction it accepts, the fast path gives exactly what `step` gives for the fields the sweep reads: length, `hasTgt` and `tgt`, and the op class (NOP, RET, JMP, LRET, IRET, other). Window members are taken again with `step` when a site's window is built (`site()`), so sites, windows and every patch are as before; stored deltas do not change (ADR 0067's format is unaffected).
- **Switch:** `WINSTUB_FASTSCAN=0` turns it off; `=check` runs both paths on every scan and stops on any difference (one workload leg runs with it).

## Consequences
- The first start of a large program patches several times faster; warm starts (cache hits) do not change.
- The failure mode is a wrong length: the sweep would desync and could pass over an %fs instruction without a site, silently reopening ADR 0058's hole (the tripwire only catches syscalls). A rescan on disagreement cannot catch this (a hidden site builds no window to compare). Safety rests on the tests: an exhaustive enumeration of the whitelist against `step` (every opcode with every ModRM, SIB where rm=4, REX on and off), a per-offset check that at every offset of real binaries the fast path either defers or equals `step`, a byte-identical scan diff on the fsscan corpus (libc, libjvm, ClickHouse, busybox, libcoreclr, python, node), and randomized streams in CI.
- Padding nops (`66 2e 0f 1f ...`), `lock`, `f2`/`f3` and `66 0f` fall back at first (4 to 14 % of instructions); each can join the whitelist later with its own enumeration.
