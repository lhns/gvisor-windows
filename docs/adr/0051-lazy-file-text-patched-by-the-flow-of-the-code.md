# 0051. Lazy pages of files without section headers or unwind information: only sites reached by direct control flow are patched

- Status: Accepted (owner, 2026-12-08; proposed by a worker, 2026-12-07; the rule is the owner's, 2026-12-07, on the evidence of results 3zd)
- Date: 2026-12-07
- Changes: ADR 0047's "every site in a page that runs is patched", for lazy pages of files (`TextData.Lazy`) only. Anonymous memory keeps ADR 0047 as it is.

## Context
- A file with neither section headers nor PT_GNU_EH_FRAME is patched a page at a time when the page first runs (ADR 0047). Every site in such a page was patched.
- UPX 4 keeps its stage-1 code and the compressed stage 2 in the same page. Stage 1 decompresses stage 2 from that page, reading the patched bytes, and the `0f 05` pairs and %fs look-alikes inside the compressed stream were patched. Stage 2 came out corrupt (results 3zd). ADR 0047 and results 3x said the stub copied its patched code; that was wrong.
- No byte test separates the stream from the code: the ADR 0042 data test also judged two real stage-1 syscalls next to UPX's strings as data (results 3zd).

## Decision
- mm tells the platform whether a lazy mapping is a file (`MapFileLazy(..., file)`). For a file, winstub keeps the mapping's original bytes and walks them from every address that faulted on its first fetch: direct jmp, jcc and call targets; a call's fall-through only if the callee reaches a ret (UPX's call-over-string). The walk stays inside the mapping and accumulates over faults.
- A page is patched at its first fetch with only the reached sites; every other site keeps its bytes. The reached instruction starts are forced decoder boundaries and part of the text cache key. A page already patched is patched again when a later walk reaches more of it.
- An unreached %fs instruction that runs faults in the rewrite modes, and the debugger runs it (`fsFault`); natively it runs as it is.
- Up to four unreached `0f 05` pairs per address space, the most code-like first, get hardware execute breakpoints (DR0–DR3, unused by winstub) in every thread. A hit runs the syscall as a request, as a ud2 site does. More than four are logged; a real syscall beyond them that runs meets the tripwire.

## Consequences
- `hello_upx` runs in all three modes, from tmpfs and from an image layer; UPX's compressed bytes keep their values (results 3zd).
- UPX 4.2.4's error path (write and exit 127 at stub +0x433, +0x43b) is reached by no direct flow, so it gets two of the breakpoints. Its label has no reference in UPX's source and no guest triggers it; the breakpoint path is tested with a syscall behind `lea; jmp *%rax` (`TestWalkLazyFile`).
- Residual: a section-less file whose code is reached only indirectly and has more than four syscalls there dies on the tripwire when the fifth runs. Data reached by a walk (bytes after a call that returns but whose return address is skipped) is patched.
- A thread that waits in the Sentry when the breakpoints change gets them when it is answered, before it runs guest code again.
- Cost: one walk per first fetch of such a page and a copy of the mapping's bytes per address space; anonymous memory and files with sections are untouched.
