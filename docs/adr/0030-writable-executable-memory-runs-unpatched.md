# 0030. Writable and executable memory runs unpatched

- Status: Accepted (decided by the coordinator on the evidence of results 2x)
- Date: 2026-11-29
- Supersedes: in ADR 0012, "anonymous executable memory (JIT) is scanned" for memory mapped writable and executable at once

## Context
Memory mapped with write and execute (W^X, ADR 0012) starts as the shared memory, read-write. The first instruction fetch from it scanned a 1 MiB window, patched every syscall and (in rewrite mode, ADR 0020) every %fs site it decoded, and mapped that patched copy read-execute. A write flipped the window back.

HotSpot's code cache is such memory. It keeps data in the same pages as its code: code blob and nmethod headers, relocations, oops, metadata, scopes and PcDescs. HotSpot reads that data back from the same addresses. The linear scan took some of those bytes for sites and patched them. In rewrite mode that was any `0x64` byte on a decoded boundary, in native mode a `0f 05`. HotSpot then read corrupted frame sizes and pc tables and crashed walking stacks (`frame::sender`, `vframeStream`, `find_callee_info_helper`). With the scan off (`WINSTUB_WXPATCH=0`, run 46266362857), javac, jshell, an 8-thread program and 30 s of GC pressure pass in all three modes; with it on, every mode crashes (docs/results/2x-jvm-crash.md). On x86 an executable page is always readable, so the platform cannot show the guest one set of bytes for reads and another for execution, and it cannot tell code from data in memory without a file.

## Decision
- The read-execute copy of a W^X window is the guest's bytes, unpatched. The window still flips between the shared memory (read-write) and the private copy (read-execute) on write and fetch faults, as before.
- In rewrite mode the %fs base is zero, so an %fs instruction in such a copy faults on the bare operand. The debugger runs it in the thread's own veneer, as for a ud2 site (`fsFault`).
- Not changed: memory made executable without write (mmap R-X, or mprotect from RW to R-X) is still scanned and patched as text. The memory file's sections stay read-write; the copy is what is executable.

## Consequences
- Java runs in every mode (results 2x). Any JIT that keeps RWX code and data together gets its bytes as written.
- A `syscall` instruction in writable and executable memory is not supported, and what it does is undefined. It is not patched, so it runs as a Windows system call in the stub process, with the Linux number in eax as the NT service number and the Linux arguments in registers. The tripwire (`WINSTUB_TRIPWIRE=1`, set only in the windows-platform and windows-sentry-guests workflows, not in podman-windows or in a release) notices it only after the kernel returned and then ends the address space; whatever the NT service did has happened. Without the tripwire nothing notices. Generated code from HotSpot, V8 and other common JITs makes no direct syscalls. The guest `jit_glibc` no longer runs a syscall from RWX memory (its jit2 now checks a rewrite without one, and jit3 is gone).
- An %fs instruction in such memory runs through the debugger only when it faults. An access whose offset from the base reaches a mapped guest address (positive offsets of 64 KiB and more) reads or writes that address instead, silently. TLS offsets from glibc and musl are negative or small.
- Each such %fs instruction costs a debug event, about as much as a ud2 site.
- Anonymous memory written and then made read-execute is still scanned without data ranges, so data there can be patched (`jitdata rx` in results 2x).
