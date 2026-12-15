# 0059. Shared executable memory runs unpatched; text of a file that is not ELF is patched by the flow of the code

- Status: Accepted (owner, 2026-12-15; proposed by a worker, 2026-12-14)
- Date: 2026-12-14
- Changes: ADR 0031's "memory made executable without write is scanned and patched as text", for shared mappings of the memory file; ADR 0047's and ADR 0051's lazy files, which now include every file that is not an x86-64 ELF file. Corrects ADR 0030's "Runtimes not affected": .NET's second mapping is not patched text since this ADR, and was stale patched text before it.

## Context
- **.NET with W^X (the default) crashed at start in all three modes** (podman-portable workloads run 49357140568).
  - The runtime creates a memfd (`doublemapper`). Its code is mapped `MAP_SHARED` with `PROT_NONE`, made read-execute with mprotect, and written through a second, read-write `MAP_SHARED` mapping of the same pages. That mapping is made for each write and unmapped after it.
  - The read-execute mapping has no text data and no file bytes to tell code from data, so it was scanned and patched like file text: a private patched copy of the pages as they were at the first fetch.
  - Code written later through the other mapping never reached that copy. The crash is a write fault at `rip == rax` on the executable page: the stub ran `00 00` (`add %al,(%rax)`) from its stale copy, while the shared memory held `48 8b f7 ...`.
  - Erlang's BEAM JIT double-maps the same way, and runs with `+JMsingle true`.
- **.NET with W^X off still crashed in the rewrite modes** (same run). A .NET assembly is a PE file: its executable section holds the CLI header, the metadata and the IL next to the precompiled (ReadyToRun) code, and the runtime maps it `PROT_READ|PROT_EXEC`.
  - `elfdata` reports nothing for a file that is not ELF, so the whole mapping was scanned and patched as code. In the rewrite modes the %fs look-alikes in the metadata were patched.
  - libcoreclr then read a pointer 0x2fd7 past the end of `Microsoft.AspNetCore.Http.Abstractions.dll`'s executable mapping and faulted (a TypeDef token in `rsi`).
  - Native mode patches only syscall look-alikes, which these assemblies happened not to hold.
- The guests `jitdata dual` and `jitdata file` reproduce both: the first dies with SIGSEGV, the second finds its data changed (windows-sentry-guests).

## Decision
- **Shared executable memory.** An executable mapping of a `MAP_SHARED` vma whose pages are the memory file's (memfd, tmpfs, shared anonymous memory) goes to the platform unpatched, by the route of ADR 0049 (`MapFileUnpatched`).
  - winstub maps the shared memory itself there, read-execute: what runs is what any mapping last wrote.
  - The platform treats it as it treats writable and executable memory (ADR 0031). In the rewrite modes an %fs instruction there faults on its bare operand and the debugger runs it in the thread's veneer (`fsFault`).
  - A shared mapping of another file is a private copy in any case and keeps its route.
- **Text of a file that is not ELF.** `elfdata.Analyze` reports such a file as lazy (`TextData.Lazy`), as a section-less ELF file is (ADR 0047, 0051).
  - A page is patched when it first runs, with only the sites the flow of the code reaches from the addresses that ran. Data that no code reaches keeps its bytes.

## Consequences
- .NET runs with W^X in all three modes, and with W^X off in the rewrite modes too.
- **Not supported:** a raw `syscall` in code that runs from a shared mapping. It is the limitation of ADR 0030, now for shared memory as well as writable and executable memory. The tripwire reports it.
  - JITs that double-map (.NET, BEAM) call their runtime for system calls.
  - Code that is mapped shared and executable without a JIT (a memfd loader that maps its payload `MAP_SHARED`) loses its syscall patching.
- **Cost.**
  - In the rewrite modes, each %fs instruction that runs from a shared mapping is a debug event, as in writable and executable memory.
  - A page of a non-ELF file costs one fetch fault and one walk when it first runs, as UPX's pages do. Indirectly reached syscalls in such a file get the four breakpoints of ADR 0051, and beyond them the tripwire.
- **Tests.**
  - The guests `jitdata dual` and `jitdata file`.
  - `TestExecRoute` (the shared route) and `TestLazyELF` in elfdata (a file that is not ELF is lazy).
