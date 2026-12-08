# 0047. Code without a file, or in a file that does not separate code from data, is patched a page at a time, when the page first runs

- Status: Proposed (worker, 2026-12-04; direction from the owner, 2026-12-04, after rejecting "accept the limit"; the number is provisional until the coordinator assigns it)
- Date: 2026-12-04
- Changes: ADR 0030's and ADR 0031's "Not changed" item for memory without a file, and for ELF files with neither section headers nor PT_GNU_EH_FRAME. Other file text is still scanned and patched when it is mapped.

## Context
- Writable and executable memory runs unpatched (ADR 0030, 0031), because a JIT such as HotSpot keeps data next to its code and reads it back.
- Memory a program writes and then makes read-execute with mprotect was scanned and patched like file text when it was mapped, with no data ranges and no FDEs. The guest `jitdata rx` showed the cost: a blob of syscall and %fs patterns next to a function in such memory changed in all three legs (`rx: byte 32 of the blob is ff, not b8`, windows-sentry-guests run 47012731264).
- The gating guest `jit_glibc` shows why the patching is needed: jit1 writes `mov $39,%eax; syscall; ret` into an anonymous RW page, mprotects it R-X and calls it. Unpatched, the syscall would enter the NT kernel with the Linux number as an NT service number, before anything can trap it. Self-extracting programs (UPX), binary translators and loaders do the same.
- A UPX-packed program keeps its compressed payload in its executable segment, and the file has no section headers and no unwind information, so neither ADR 0029 nor ADR 0042 can tell the payload from code. The eager sweep patched `0f 05` pairs in the payload, and the decompressor produced a corrupt program (node `platform-upx-anon-rx-segv`, results 3x).
- On x86 a page that executes can be read, so reads and fetches of one page cannot see different bytes (ADR 0030). A page that never runs, though, needs no patch.

## Decision
- mm marks the pmas of memory without a Mappable (anonymous private memory, heap, stack; `pma.anon`), and elfdata marks ELF files with neither usable section headers nor PT_GNU_EH_FRAME (`TextData.Lazy`; Go binaries and normal binaries have section headers). Both are mapped through `platform.LazyTextMapper.MapFileLazy`.
- winstub maps such memory, when it is executable without write, as a read-only view of the shared memory (a lazy view), not executable; a file that is not the memory file is copied into a private section first.
- The first instruction fetch from a page of it is an access violation of kind 8. The debugger patches that 4 KiB page as any text piece is patched (`mapText`: every site in the page, the same seams, zones, text cache and history), maps the patched copy read-execute in its place, and the thread runs the fetch again.
- A page that never runs keeps the guest's bytes. Every site in a page that runs is patched, because an indirect jump into the page later cannot be trapped.
- No look-ahead to other pages: following direct jumps and calls was considered, and is not built, because the first-fetch faults are not measurable in the JIT workloads (results 3v).
- Other file text, and memory that is writable and executable, are unchanged. `WINSTUB_LAZYTEXT=0` patches all of it when it is mapped, as before.

## Consequences
- Data in pages that never execute is no longer changed (guest `jitdata rxpage`, required; UPX's payload). jit1 keeps working: its page is patched at its first fetch.
- Residual: data in a page that also runs code is patched, as before. (Its %fs look-alikes no longer: ADR 0053.) `jitdata rx` keeps its blob in the page of the function it calls, and stays a known failure. A JIT that keeps such data next to its code (with mprotect-based W^X) can still find a syscall or %fs look-alike there changed.
- Cost: one debug event per anonymous page the first time it runs, and again after each mprotect back to RW and R-X. HotSpot's code cache is RWX and takes no such fault: javac and jshell counted none (results 3v).
- A thread that faults on a lazy page that was replaced meanwhile goes the usual fault path.
- Correction (2026-12-07, results 3zd): the next item is wrong. UPX's stub does not copy its patched code: it decompresses stage 2 from compressed bytes in its own running page, and the patch had changed `0f 05` pairs and %fs look-alikes in those bytes. ADR 0051 patches such pages by the flow of the code.
- Not covered: a program that copies code it has already run, patches included, and runs the copy. UPX's stub does that, so `hello_upx` still dies and is a known case. The patches are jumps relative to where they were made. Restoring copied patches before a page is patched is the follow-up (node `platform-upx-anon-rx-segv`).
