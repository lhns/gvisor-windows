# 0068. A fast length path in the scan, deferring to x86asm for everything it does not model

- Status: Accepted (owner, 2026-12-21)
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

## Evidence (branch fast-scan, 417918525)
- Equivalence (windows-fsscan 50830678340): the exhaustive enumeration took 41,384,044 encodings through the fast path, every one equal to `step` (WINSTUB_FASTENUM=1); at every offset of the corpus (4,194,304 seeded offsets for texts over 8 MiB: ClickHouse, node, libjvm, podman, netavark) the fast path deferred or matched `step`; scan results byte-identical with the path on and off on the corpus (libc, libm, libjvm, libpython, busybox, podman, netavark, ClickHouse, libcoreclr, node) and on random buffers and instruction streams.
- Scan speed in the same test: ClickHouse 290 MB 5.80 to 1.97 s, libjvm and podman 2.9x, netavark 4.3x, libcoreclr 2.6x, libc 2.5x, libm 1.9x.
- ClickHouse cold first start, native, one runner, interleaved off/on/off/on (windows-profile 50837160465): scan 19.9 and 19.6 s to 6.7 and 6.6 s, all first-time patching 21.3 and 21.0 s to 8.2 and 8.1 s (2.6x), the run to the server's exit 23.1 and 23.7 s to 14.0 and 11.9 s; 81 % of the instructions through the fast path. (ClickHouse exits 246 in every leg: a known defect, gw:platform-guest-reads-patched-code.)
- `WINSTUB_FASTSCAN=check` legs (same run: ClickHouse rewrite-fxsave, dotnet native and rewrite-fxsave): both paths on every scan of real lazy and whole-mapping texts, no difference (a difference stops the engine).
- Gates: windows-platform 50830687011 (all tests) and 50843541280 (TestFSBaseLostSilent count=10), ci 50830696838, merge gate 50843551033 PASS (0 FAIL; it runs warm from the text cache, so it cannot show this gain), appmem (same run): private memory at the app check 691-696 MB against 785-807 for v0.8.0 in rewrite-fxsave, 470-481 against 541-565 natively; idle 464-465 and 334-339 MB. podman-portable workloads dotnet, rabbitmq, clickhouse, debuggers in all modes 50843559870: no row worse than the last pin's run.
- Memory against the windows engine it merges into (the owner's condition; windows-profile 50859334960, fast-scan 2e0d5899d3 against windows fb849fb85c, rotated order on three runners): rewrite-fxsave at the app check 696-699 MB against 704-709, idle 463-465 against 475-478; native 471-475 against 477-485, idle 333-339 against 342-349. No increase in either mode or point. (Native idle above v0.8.0's, 334-339 against 275-311 in 50843551033, predates this change: the text cache keeps native mode's veneer-patched texts since ADR 0058.)
