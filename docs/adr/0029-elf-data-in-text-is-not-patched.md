# 0029. Data in an executable ELF segment is not patched

- Status: Accepted
- Date: 2026-11-29

## Context
winstub decodes every byte of an executable mapping and patches the syscall and %fs sites it finds (ADRs 0010, 0020). Files built with old toolchains or `-z noseparate-code` keep their ELF and program headers, `.dynsym`, `.dynstr`, relocations, `.rodata` and `.eh_frame` in the same R E segment as `.text`. The scan patched bytes there: `fread\0strcmp` in libjli.so's `.dynstr` (the `d` is an %fs prefix) became a veneer jump, and every Java tool in eclipse-temurin:21-jdk died with `undefined symbol: freastrcmp`. A `mov $nr,%eax; syscall` pattern in data is patched in native mode too (docs/results/2w-java-dynstr-patching.md). The platform cannot find this out alone: `MapFile` gets offsets into a memory or image file, pieces of a segment arrive in any order, and the section headers and the dynamic table are not in the mapped bytes.

## Decision
- At an mmap with PROT_EXEC of a file, mm reads the file's ELF headers (`pkg/sentry/mm/elfdata`) and records on the vma the file ranges that are data in its executable segments: with section headers, the allocated sections without SHF_EXECINSTR, plus the ELF and program headers. Without section headers, it records the headers, PT_INTERP, PT_NOTE, PT_DYNAMIC, PT_GNU_EH_FRAME and PT_GNU_PROPERTY, and the dynamic tables whose sizes the dynamic table gives. pmas carry the ranges. A platform that implements `platform.TextDataMapper` gets them with each mapping (`MapFileText`). Gated by `mm.TextDataHints`, which winstub sets (`WINSTUB_TEXTDATA=0` turns it off).
- winstub decodes the data as nops (the decoder stays in step where the code resumes) and keeps every patch and window off it. The kept head and tail bytes are masked the same way, and the ranges are kept per piece for reseam and fixHead. The text cache key includes the ranges.
- The file decides what is code: the scan trusts section headers that agree with the program headers. A wrong range can only remove code from the scan. Section headers that are missing or disagree fall back to the program headers, and `elfdata.Ranges` returns nil (scan everything, as before) when a range would overlap an SHF_EXECINSTR section or the entry point, or when the file is not an x86-64 ELF. 2026-12-10: `Ranges` is unexported; `Analyze` is the API.

## Consequences
- Data in old-layout binaries stays as the file has it in every mode, and Java runs. Binaries from current GNU toolchains (separate code segment) have no data in their R E segments and get no ranges. Go binaries have their headers and notes there (the first page before `.text`), so the engine and every Go program take the new path for those few bytes.
- A guest that lies in its section headers, marking real code as data, gets that code unpatched. A syscall there runs as a Windows system call in the stub process; with `WINSTUB_TRIPWIRE` on (CI), the instrumentation callback ends the address space (TestTripwire). Only that guest's own process is affected, and a guest that runs code outside its text can already reach the NT API (ADR 0022).
- Code outside every SHF_EXECINSTR section in a file with section headers is still scanned, as are executable mappings without a file, and a file mapping made executable later by mprotect.
- Each executable file mmap costs three or four small reads of the file's headers.
