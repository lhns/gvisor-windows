# 0053. %fs instructions in lazy anonymous text are not patched; the debugger runs them

- Status: Accepted (owner did not object, 2026-12-09; the rule is the coordinator's pick of 2026-12-08)
- Date: 2026-12-08
- Changes: ADR 0047's "every site in a page that runs is patched", for %fs sites in anonymous memory. Syscall sites keep ADR 0047.

## Context
- ADR 0047 patches a page of anonymous read-execute memory at its first fetch, every syscall and %fs site in it.
- A packer's decompressed program is all anonymous text. UPX 4.2.4's own tool has one read-execute segment (0x400000 to 0x5feae4) that holds its code, read-only data and exception tables, and no PT_GNU_EH_FRAME.
- In the rewrite modes, patching %fs look-alikes in those pages broke C++ exception handling: `upx --version` ended with `terminate called after throwing an instance of 'CantPackException'` (results 3zg). The same program unpacked (file text with sections) ran, and so did the packed one with no %fs site of anonymous text patched.
- An %fs instruction, unlike a syscall, can be trapped exactly: in the rewrite modes the %fs base is zero, the access faults, and the debugger runs the instruction (`fsFault`, as for unreached %fs in lazy file text, ADR 0051).

## Decision
- In lazy anonymous text no %fs site is patched and none is split at a piece end. `fsFault` runs every %fs instruction there that executes.
- Syscall sites are patched as ADR 0047 says; the sweep resumes at the address of the page's first fetch (results 3zg).
- Native mode patches no %fs and is unchanged; so are file text, lazy file text (ADR 0051) and writable-executable memory.

## Consequences
- Data next to code in anonymous memory keeps its %fs look-alikes in every mode (`TestLazyAnonFSData`); UPX's own tool runs in the rewrite modes.
- Cost: one debug event per execution of an %fs instruction in such memory. `upx --best --lzma` of a 800 KB program took 826 and 856 ms against 728 and 827 ms for the unpacked tool (rewrite, rewrite-fxsave; results 3zg). A JIT that keeps code read-execute with mprotect and reads TLS through %fs in a hot loop pays it per access; HotSpot's code cache is writable and executable and does not (ADR 0031).
- With threads, a fetch fault on a page another thread patched meanwhile now runs again instead of going to the Sentry, and `fsFault` takes lazy views of anonymous text too: an %fs instruction whose fault was in flight while its page was mapped lazily again met the FS tripwire (a UPX-packed Go program, results 3zg).
- Residual: a syscall look-alike in data in a page that runs is still patched (`jitdata rx`, ADR 0047).
