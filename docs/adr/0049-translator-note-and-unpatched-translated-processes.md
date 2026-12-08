# 0049. A translator announces itself with an ELF note; the platform leaves its program's memory unpatched

- Status: Accepted (owner, 2026-12-08; proposed by an experiment worker, 2026-12-04, on the evidence of results 3y)
- Date: 2026-12-04
- Amends: ADR 0010 and ADR 0047 for translated processes only. Every other process is patched as before.
- Builds on: ADR 0048 (draft, branch `dr-spike`), prerequisites 2 and 3.

## Context
- winstub patches `syscall` instructions in every executable mapping: file text (ADR 0010, 0042) and anonymous memory made read-execute (ADR 0047). Bytes that only look like a syscall get changed too (`jitdata rx`).
- A same-ISA translator such as DynamoRIO never executes the program's bytes. It decodes them and runs copies from its code cache. For it, patching the program is harmful: DynamoRIO decodes the patched bytes, jumps into the stub's veneers included.
- The Sentry cannot tell DynamoRIO's memory from the program's by looking at it: both have file-backed R-X text and anonymous R-X memory (results 3w). DynamoRIO has to say so itself.
- The owner's DynamoRIO fork now has a build option, `SINGLE_SEGMENT_TLS` (branch `single-segment-fs`, results 3y). It keeps all TLS in %fs and runs the program's syscalls from a `syscall` in `libdynamorio.so`'s text. Nothing in its generated code or code cache needs patching.

## Decision
- **The announcement is an ELF note** in the translator's executable: name `gVisor`, type 1 (`NT_GVISOR_TRANSLATOR`), no descriptor. The fork emits it only under `SINGLE_SEGMENT_TLS`. DynamoRIO's early injection executes `libdynamorio.so` itself, so the note is on the process's initial executable.
- **The loader checks it** in `loadInitialELF`, before anything is mapped (`elfdata.HasTranslatorNote`). With the note, the new address space is *translated*: a flag on the `MemoryManager`, plus the translator file's identity (device, inode, size, modification time). Fork copies both. Exec makes a new address space, so the flag never leaks into a program that is not translated.
- **Only the translator's text is patched.** Every mapping of the translator's file is marked `translatorText`, whatever its protection at mmap time. In `mapFileLocked`, the single place where executable memory reaches the platform, every other executable mapping of a translated process goes to `platform.UnpatchedMapper.MapFileUnpatched`. That covers file text, anonymous memory and JIT memory alike.
  - winstub maps memory-file ranges directly, as sections at the requested protection.
  - Other files are copied into a private section unpatched. A `raw` flag keeps such views out of every consumer of patched text: text cache, journal, edge repair (`reseam`, `fixHead`), `removeRange`.
- **The translator's own syscalls stay visible** because they are in its text: DynamoRIO's own syscalls, and the stubs through which its generated code runs the program's syscalls. The platform patches them as in any binary.
- **Translated processes run only in the native %fs mode.** A rewrite-mode platform (`WINSTUB_FSMODE=rewrite`) refuses the exec with ENOEXEC and a log line. There, every %fs access in DynamoRIO's code cache would go through the debugger (results 3w).
- **No new trust.** Any binary can carry the note. The note only takes patching away from its own process. A raw syscall in that process's unpatched memory still meets the tripwire, so the process dies, as any unpatched syscall would.

## Consequences
- **Byte-exact program memory.** A program run under DynamoRIO in the native leg keeps its bytes exactly, in file text, in RWX memory and in memory made read-execute (`jitdata`, `jitdata rx`).
- **Merge obligation.** ADR 0047's per-page first-run patching of anonymous memory (branch `platform-leftovers`, not merged) patches outside `mapFileLocked`. When it is merged, it must skip translated address spaces, or it breaks this ADR's guarantee.
- **Open: libraries without the note.** DynamoRIO's private libraries (a client, `libdrmgr`) are other files, so they are mapped unpatched. A syscall in their own text would meet the tripwire. Plain `drrun` without a client was the only case measured. Supporting clients needs either the note on each such library or a way for the translator to name them.
- **The identity is a stat key.** A translator file changed while a process runs (another mtime) no longer counts as the translator for later mappings, which then go unpatched. A translator reached through anything other than a file description is never recognized.
- **The user-facing mode is not decided.** This ADR is the engine mechanism only. Selection, packaging and the launcher (ADR 0048) are paused (owner, 2026-12-04).
