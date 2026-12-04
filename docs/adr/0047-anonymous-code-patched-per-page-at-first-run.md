# 0047. Anonymous code is patched one page at a time, when the page first runs

- Status: Proposed (worker, 2026-12-04; direction from the owner, 2026-12-04, after rejecting "accept the limit"; the number is provisional until the coordinator assigns it)
- Date: 2026-12-04
- Changes: ADR 0030's and ADR 0031's "Not changed" item for memory without a file. Memory made executable without write that comes from a file is still scanned and patched when it is mapped.

## Context
- Writable and executable memory runs unpatched (ADR 0030, 0031), because a JIT such as HotSpot keeps data next to its code and reads it back.
- Memory a program writes and then makes read-execute with mprotect was scanned and patched like file text when it was mapped, with no data ranges and no FDEs. The guest `jitdata rx` showed the cost: a blob of syscall and %fs patterns next to a function in such memory changed in all three legs (`rx: byte 32 of the blob is ff, not b8`, windows-sentry-guests run 47012731264).
- The gating guest `jit_glibc` shows why the patching is needed: jit1 writes `mov $39,%eax; syscall; ret` into an anonymous RW page, mprotects it R-X and calls it. Unpatched, the syscall would enter the NT kernel with the Linux number as an NT service number, before anything can trap it. Self-extracting programs (UPX), binary translators and loaders do the same.
- On x86 a page that executes can be read, so reads and fetches of one page cannot see different bytes (ADR 0030). A page that never runs, though, needs no patch.

## Decision
- mm marks the pmas of memory without a Mappable (anonymous private memory, heap, stack; `pma.anon`) and maps them through `platform.AnonTextMapper.MapFileAnon`.
- winstub maps such memory, when it is executable without write, as a read-only view of the shared memory (a lazy view), not executable.
- The first instruction fetch from a page of it is an access violation of kind 8. The debugger patches that 4 KiB page as any text piece is patched (`mapText`: every site in the page, the same seams, zones, text cache and history), maps the patched copy read-execute in its place, and the thread runs the fetch again.
- A page that never runs keeps the guest's bytes. Every site in a page that runs is patched, because an indirect jump into the page later cannot be trapped.
- No look-ahead to other pages: following direct jumps and calls was considered, and is not built, because the first-fetch faults are not measurable in the JIT workloads (results 3v).
- File text, and memory that is writable and executable, are unchanged. `WINSTUB_LAZYANON=0` patches anonymous code when it is mapped, as before.

## Consequences
- Data in anonymous pages that never execute is no longer changed (guest `jitdata rxpage`, required). jit1 keeps working: its page is patched at its first fetch.
- Residual: data in a page that also runs code is patched, as before. `jitdata rx` keeps its blob in the page of the function it calls, and stays a known failure. A JIT that keeps such data next to its code (with mprotect-based W^X) can still find a syscall or %fs look-alike there changed.
- Cost: one debug event per anonymous page the first time it runs, and again after each mprotect back to RW and R-X. HotSpot's code cache is RWX and takes no such fault: javac and jshell counted none (results 3v).
- A thread that faults on a lazy page that was replaced meanwhile goes the usual fault path.
