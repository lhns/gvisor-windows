# 0030. Writable and executable memory runs unpatched

- Status: Accepted (decided by the coordinator on the evidence of results 2x)
- Date: 2026-11-29
- Supersedes: in ADR 0012, "anonymous executable memory (JIT) is scanned" for memory mapped writable and executable at once
- Superseded in part by: ADR 0031, which removes the window flips and the private copy (writable and executable memory is one read-write-execute view of the shared memory). The rest of this decision stands. The tripwire of the Limitation below is on by default since results 3c, releases included (`WINSTUB_TRIPWIRE=0` turns it off).
- Corrected by: ADR 0059. .NET's second mapping is shared (a memfd mapped twice); it ran as stale patched text and crashed, and now runs unpatched like writable and executable memory.

## Context
Memory mapped with write and execute (W^X, ADR 0012) starts as the shared memory, read-write. The first instruction fetch from it scanned a 1 MiB window, patched every syscall and (in rewrite mode, ADR 0020) every %fs site it decoded, and mapped that patched copy read-execute. A write flipped the window back.

HotSpot's code cache is such memory. It keeps data in the same pages as its code: code blob and nmethod headers, relocations, oops, metadata, scopes and PcDescs. HotSpot reads that data back from the same addresses. The linear scan took some of those bytes for sites and patched them. In rewrite mode that was any `0x64` byte on a decoded boundary, in native mode a `0f 05`. HotSpot then read corrupted frame sizes and pc tables and crashed walking stacks (`frame::sender`, `vframeStream`, `find_callee_info_helper`). With the scan off (`WINSTUB_WXPATCH=0`, run 46266362857), javac, jshell, an 8-thread program and 30 s of GC pressure pass in all three modes; with it on, every mode crashes (docs/results/2x-jvm-crash.md). On x86 an executable page is always readable, so the platform cannot show the guest one set of bytes for reads and another for execution, and it cannot tell code from data in memory without a file.

## Decision
- The read-execute copy of a W^X window is the guest's bytes, unpatched. The window still flips between the shared memory (read-write) and the private copy (read-execute) on write and fetch faults, as before.
- In rewrite mode the %fs base is zero, so an %fs instruction in such a copy faults on the bare operand. The debugger runs it in the thread's own veneer, as for a ud2 site (`fsFault`).
- Not changed: memory made executable without write (mmap R-X, or mprotect from RW to R-X) is still scanned and patched as text. The memory file's sections stay read-write; the copy is what is executable.

## Limitation
- **Not supported:** a raw `syscall` instruction in code that a program writes into memory mapped writable and executable at once, and runs from there. Code made executable without write (mmap R-X, or mprotect from RW to R-X) is still patched, and so is all code loaded from files (libc, ld.so, the program).
- **What happens:** undefined. The instruction is not patched, so it enters the Windows kernel as an NT system call of the stub process: the Linux number in eax is taken as an NT service number (both are small, so it names a real service), with the Linux arguments in registers. Whatever that service does happens; the guest gets an NT status in rax.
  - With the tripwire on (`WINSTUB_TRIPWIRE=1`, set only in the windows-platform and windows-sentry-guests workflows), the instrumentation callback sees the return into guest code after a `syscall` and ends the address space: the program dies, after the NT service ran. Without it (podman-windows, releases, users) nothing notices.
- **Runtimes not affected:** HotSpot (JVM), V8 (Node.js, Chromium), .NET, PyPy and LuaJIT generate code that calls libc or their own runtime for system calls, and that code is patched; their generated code has no `syscall` instruction. (.NET 7 and later also map their code read-execute through a second mapping, which is patched text.) Affected would be tools that emit raw syscalls into RWX memory: binary translators and instrumenters (QEMU user mode, Valgrind, DynamoRIO, Pin) and hand-written shellcode loaders.
- **How to recognise it:** with the tripwire, the log line `winstub: TRIPWIRE: the kernel returned to <address> in guest text, after a syscall instruction that was not patched` and the process killed. Without it, a system call that returns a large negative or NT status value (`0xC000....`), or does nothing, from code in an anonymous RWX mapping (`rwxp` in /proc/<pid>/maps).

## Consequences
- Java runs in every mode (results 2x). Any JIT that keeps RWX code and data together gets its bytes as written.
- The guest `jit_glibc` no longer runs a syscall from RWX memory: its jit2 now checks a rewrite without one, and jit3 is gone. See Limitation.
- An %fs instruction in such memory runs through the debugger only when it faults. An access whose offset from the base reaches a mapped guest address (positive offsets of 64 KiB and more) reads or writes that address instead, silently. TLS offsets from glibc and musl are negative or small.
- Each such %fs instruction costs a debug event, about as much as a ud2 site.
- Anonymous memory written and then made read-execute is still scanned without data ranges, so data there can be patched (`jitdata rx` in results 2x).
