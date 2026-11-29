# 2w: Java's string table patched as code

Branch `scan-elf-data`, off `windows` at 8585a2dd4, with `windows` at a01691738 (scan-speed) merged in.

Verdict: winstub patched data in executable ELF segments as code in every mode, which broke Java in the rewrite modes; the platform now gets the file's data ranges (ADR 0029), data stays unpatched in all three modes, and Java gets past libjli.so but the JVM still crashes walking stacks.

## Symptom

In rewrite-fxsave mode on the development VM, through podman-portable (gvisor-windows a01691738), `java -version`, `javac -version` and `jshell` in `docker.io/library/eclipse-temurin:21-jdk` all die:

```
symbol lookup error: /opt/java/openjdk/bin/../lib/libjli.so: undefined symbol: freastrcmp, version GLIBC_2.2.5
```

libjli.so inside the container has the same SHA-256 as on Linux (97ba6c83...), so the file is intact and the bytes change in memory.

## Cause

libjli.so is built with an old toolchain. It has one `LOAD R E` segment over file offsets 0 to 0x18330. That segment holds the ELF and program headers, `.dynsym` (0x228), `.dynstr` (0xc00, 0x4d6 bytes), `.gnu.hash`, `.rela.dyn`, `.rela.plt`, `.text` (from 0x2690), `.rodata` (0x11ee0) and `.eh_frame`. At 0xcc1, `.dynstr` holds `fread\0strcmp`, and `d` (0x64) is the %fs segment prefix.

The platform treats every byte of a read-execute mapping as code:

- `MapFile` (`pkg/sentry/platform/winstub/aspace_windows.go:501` at a01691738) marks any mapping with execute and without write as text.
- `patchText(content, lo, hi)` (`:639`, `:923`) hands all of the mapping to `patchCode`.
- `patchCode` (`patch_windows.go:196-206`) scans all of it and patches every site the decoder finds. With `-z noseparate-code` that includes `.dynstr`, `.rodata` and the rest.

Decoded from a boundary in `.dynstr`, `64 00 73 74` is `add %dh,%fs:0x74(%rbx)`, an %fs instruction. In rewrite modes it became a veneer jump with int3 filler, so the dynamic linker read `freastrcmp`.

The platform cannot tell code from data by itself. It gets offsets into a memory or image file, not ELF file offsets. A segment arrives in pieces, in any order. The section headers (end of file) and the dynamic table (data segment) are not in the mapped bytes.

### Native mode is affected too

Syscall patching hits data the same way. The guest below (`nosep_data`) puts `mov $39,%eax; syscall` and %fs patterns in `.rodata` of a `-z noseparate-code` executable and library. Before the fix it failed in all three legs with the same bytes (run [46252280769](https://github.com/lhns/gvisor-windows/actions/runs/46252280769), commit 6887de7d1):

```
exe: byte 32 of the blob is ff, not b8
lib: byte 32 of the blob is ff, not b8
```

Byte 32 is the `mov`, rewritten to `jmp *slot`. Java itself needs an %fs prefix or a syscall pattern on a decoded boundary in its tables. Java's own failure occurs only in rewrite modes; see the `-notextdata` runs under Java below.

## Fix (ADR 0029)

- **mm** (`pkg/sentry/mm/textdata.go`, `pkg/sentry/mm/elfdata`). At an mmap with PROT_EXEC of a file, before `mappingMu`, mm reads the ELF headers through the file description and records the data ranges of the executable segments on the vma.
  - With section headers: the allocated sections without SHF_EXECINSTR, plus the ELF and program headers.
  - Without: the headers, PT_INTERP, PT_NOTE, PT_DYNAMIC, PT_GNU_EH_FRAME, PT_GNU_PROPERTY and the sized dynamic tables (STRTAB, REL/RELA, JMPREL, HASH, GNU_HASH, and SYMTAB and VERSYM sized from the hash table).
  - pmas carry the ranges, as Mappable offsets that follow splits, merges, fork, mremap and copy-on-write.
  - `mapASLocked` hands them to an address space that implements `platform.TextDataMapper` (`MapFileText`).
  - The gate is `mm.TextDataHints`, which winstub sets; `WINSTUB_TEXTDATA=0` turns it off.
- **Safety.** `elfdata.Ranges` gives up and returns nil, so everything is scanned as before, when the file is not x86-64 ELF or a range would cover an SHF_EXECINSTR section or the entry point. Section headers that disagree with the program headers fall back to the program-header path.
- **winstub** (`textdata_windows.go`):
  - A piece's data is decoded as 9-byte nops and then 1-byte nops up to the range end. The decoder stays in step where code resumes, and no site can be found in data.
  - The data ranges are added to `patchCode`'s `keep`, so no patch window covers them. The original bytes go back afterwards.
  - The kept head and tail bytes are masked the same way. `reseam` masks the current bytes before comparing and puts data back into what it writes. `fixHead` masks and unmasks too.
  - `as.textData` keeps the ranges per piece. It is moved to the remainder when a piece is cut, and it lives in the text-cache snapshot, rekeyed on relocation and cleared on recycle.
  - The text-cache key (ADR 0024) includes the ranges. The same bytes mapped with other ranges do not hit.
- **Scope.** Binaries from current GNU toolchains (separate code segment) get no ranges. Go binaries do: their R E segment starts at file offset 0 with the headers and `.note.go.buildid`, so the engine and every Go guest take the new path for those bytes.

## Tests

- `nosep_data` (windows-sentry-guests, `test/guests/nosep.c`). A dynamic PIE and `libnosep.so`, both `-z noseparate-code`. Each compares a `.rodata` blob of syscall, %fs and `fread\0strcmp` patterns with a `.data` copy of the same bytes. It failed before the fix in native, rewrite and rewrite-fxsave (46252280769) and passes after it (46254127794 on 4c84b1dea; gate runs below).
- `TestTextData` (windows-platform):
  - `elfdata` on synthetic ELF files: with sections, without sections (dynamic table), the entry point inside data (nil), truncated section headers (headers only).
  - A page with data before code mapped with `MapFileText`: the data is unchanged in three address spaces (patched, kept, cache hit), and the syscalls after it run.
  - The same bytes through `MapFile` come out patched, so the cache keeps the two apart.
- `TestTextDataSeams` (windows-platform):
  - A two-page piece with data at the start of each page, mapped before the page below it. The lower page's last byte begins an instruction that runs into the data, so reseam repatches the seam. This is done in three address spaces, so the cache is used.
  - Then the piece's first page is unmapped and mapped again.
  - The data is unchanged at every step and the code runs.
  - It also logs the time of a 4 MiB piece mapped as code and as data (`TEXTDATA`).

## Gates

On c3eb2e017 (with the Java check):

| workflow | run | result |
|---|---|---|
| windows-sentry-guests (native, rewrite, rewrite-fxsave; `nosep_data` passes in each) | [46255505326](https://github.com/lhns/gvisor-windows/actions/runs/46255505326) | success |
| windows-platform (all three legs, with TestTextData and TestTextDataSeams) | [46255510551](https://github.com/lhns/gvisor-windows/actions/runs/46255510551) | success |
| windows-runsc | [46255514409](https://github.com/lhns/gvisor-windows/actions/runs/46255514409) | success |
| podman-windows, modes native, rewrite, rewrite-fxsave, `java=true` | [46255517944](https://github.com/lhns/gvisor-windows/actions/runs/46255517944) | success (steps 1-10 pass in every mode) |

After `windows` at 16dec1ee2 (nat-dump) was merged, the gates ran again on a06f56899: windows-sentry-guests [46264335630](https://github.com/lhns/gvisor-windows/actions/runs/46264335630), windows-platform [46264342894](https://github.com/lhns/gvisor-windows/actions/runs/46264342894), windows-runsc [46264346993](https://github.com/lhns/gvisor-windows/actions/runs/46264346993) and podman-windows in all three modes [46264351898](https://github.com/lhns/gvisor-windows/actions/runs/46264351898), without the Java check. All succeeded.

The first fix commit, 4c84b1dea, also passed windows-sentry-guests (46254127794), windows-platform (46254130342) and windows-runsc (46254133867). The branch then merged `windows` at a01691738 (scan-speed). The trial merge had no Go conflicts.

Cost:

- Sentry-guest TIMING medians on 46255505326 (hello_glibc 33.8 / 38.8 / 39.2 ms, hello_go 49.3 / 52.1 / 50.1 ms for native / rewrite / rewrite-fxsave) are within the spread of `windows` ci run 46215716782 (35.4 / 40.1 / 43.9 and 48.7 / 51.6 / 51.2). Runners differ, so this rules out a large slowdown, not a small one.
- `TEXTDATA` (TestTextDataSeams), first mapping of 4 MiB of pattern-free random bytes: as code 7.9 / 234 / 331 ms, as data 14.0 / 76 / 112 ms (native / rewrite / rewrite-fxsave). Data costs about 6 ms more than code in native mode and less in the rewrite modes.

## Java

`javac -version` and `echo 'System.out.println(12345*7);' | jshell -q` in eclipse-temurin:21-jdk, through the engine, after the acceptance (podman-windows `java=true`, run 46255517944):

| mode | `undefined symbol: freastrcmp` | javac -version | jshell |
|---|---|---|---|
| native | gone | `javac 21.0.13.1` | JVM SIGSEGV in `SharedRuntime::find_callee_info_helper` (libjvm.so+0xdd87c3), after 1492 s |
| rewrite | gone | JVM SIGSEGV in `frame::sender` (libjvm.so+0x575856) | the same SIGSEGV |
| rewrite-fxsave | gone | `javac 21.0.13.1` | JVM SIGSEGV in `vframeStream::vframeStream` (+0x681b11), then in `frame::sender` |

The libjli.so failure is fixed in every mode. Java is not yet usable: the JVM then crashes while walking thread stacks (HotSpot `frame::sender`, `vframeStream`, the callee lookup of a call site). The crash is in libjvm's own code, mostly in rewrite modes, and jshell crashes in native mode too. This is a different defect from this one (node `platform-jvm-stack-walk-crash`). It is not diagnosed here: the hs_err files stay in the containers, which `--rm` removes.

With the fix turned off (`WINSTUB_TEXTDATA=0`, podman-windows modes `*-notextdata`, run [46258049538](https://github.com/lhns/gvisor-windows/actions/runs/46258049538), same commit):

| mode | javac -version | jshell |
|---|---|---|
| native-notextdata | `javac 21.0.13.1` | JVM SIGSEGV in JIT code (`jdk.internal.org.objectweb.asm.Frame.execute`, c1), after 2144 s |
| rewrite-notextdata | `undefined symbol: freastrcmp` | `undefined symbol: freastrcmp` |
| rewrite-fxsave-notextdata | `undefined symbol: freastrcmp` | `undefined symbol: freastrcmp` |

So the libjli.so failure happens only in the rewrite modes, where the %fs pattern is patched. Native mode patches data too (the guest above shows it), but Java's tables did not happen to hold a syscall pattern on a decoded boundary. The jshell crash in native mode is there with and without the fix, so the fix did not cause it.

## Open

- Without section headers, `.rodata`, `.eh_frame` and the version tables (`DT_VERDEF`, `DT_VERNEED`) are still scanned as code. Only the program-header and dynamic-table ranges are excluded.
- A file mapping made executable later by mprotect gets no ranges, and is scanned whole as before. glibc's ld.so maps segments with their final protection, so this does not affect it.
- Each executable file mmap reads the file's headers (three or four small reads). No cache.
