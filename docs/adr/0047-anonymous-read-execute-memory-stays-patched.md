# 0047. Memory made read-execute without a file stays patched

- Status: Proposed (worker, 2026-12-03, on the evidence of results 3v; the number is provisional until the coordinator assigns it)
- Date: 2026-12-03
- Keeps: ADR 0030's "Not changed" item, that memory made executable without write (mmap R-X, or mprotect from RW to R-X) is scanned and patched as text.

## Context
- Writable and executable memory runs unpatched (ADR 0030), because a JIT such as HotSpot keeps data next to its code there and reads it back.
- Memory a program writes and then makes read-execute with mprotect is scanned and patched like file text, with no data ranges and no FDEs. The guest `jitdata rx` shows the cost: a blob of syscall and %fs patterns after a function in such memory is changed in all three legs (`rx: byte 32 of the blob is ff, not b8`, windows-sentry-guests run 47012731264 on 4fc00e2f49).
- The guest `jit_glibc` (gating) shows the other side: `jit1` writes `mov $39,%eax; syscall; ret` into an anonymous RW page, makes it R-X with mprotect and calls it. It gets getpid's result only because the syscall is patched.
- The two guests write the same kind of bytes into the same kind of memory. One reads them back, the other runs them. On x86 a page that executes can be read, so the platform cannot show reads one set of bytes and fetches another (ADR 0030, Context). An unpatched syscall enters the NT kernel with the Linux number as an NT service number, before anything can trap it. No rule can pass both guests.
- No data-likeness rule helps: `jitdata rx`'s blob is nops and well-formed instructions, the same bytes a loader or a JIT would write as code. ADR 0042's test (`looksLikeData`) would call every site in it code.
- Who writes code with raw syscalls into memory that is then made read-execute: self-extracting executables (UPX unpacks the program into anonymous memory and mprotects it R-X), binary translators and instrumenters (QEMU user mode, Valgrind, DynamoRIO, box64), and hand-written loaders. Who keeps data that it reads back in such pages: JITs with mprotect-based W^X. HotSpot uses RWX (ADR 0030); .NET 7+ maps its code through a second, file-backed mapping; V8 calls the runtime for system calls. Patching changes their data only where it decodes as a syscall or, in the rewrite modes, an %fs instruction. No real program has been seen to break this way (node `platform-rx-anon-data-patched`: "not seen in a real program yet").
- The platform cannot tell anonymous memory from file text today: both arrive through `MapFile` from the memory file. A different rule would need a per-mapping "no file" fact from mm, which `pma.private` (copy-on-write file text) and `textData == nil` (an ELF that elfdata does not parse) are not.

## Decision
- Memory made read-execute without write stays scanned and patched as text, whether it came from a file or not. A real syscall written there keeps working.
- The cost is accepted: a JIT that keeps data in pages it makes read-execute can find a syscall or %fs look-alike in that data changed. `jitdata rx` stays in windows-sentry-guests as a known failure that documents this.

## Consequences
- UPX-packed programs, loaders and translators that write raw syscalls and then mprotect R-X keep working; `jit1` stays gating.
- A JIT with mprotect-based W^X that keeps such data next to its code can crash as HotSpot did before ADR 0030. How to recognise it: a crash in the JIT's own metadata handling (stack walks, deoptimisation, GC of code) that goes away with the program's JIT off. The way out for such a runtime would be a per-mapping rule (anonymous read-execute memory unpatched) at the price of `jit1`; that would supersede this ADR.
- Node `platform-rx-anon-data-patched` is closed by this decision once it is accepted.
