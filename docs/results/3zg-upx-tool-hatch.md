# 3zg: UPX itself runs: the first fetch of a lazy anonymous page is an instruction start

Verdict: UPX 4.2.4's own tool now runs in all three modes, in the guests and in podman-portable's `podman build` (pack, test and run of a packed Go program). Three defects stood in the way. The sweep of a lazy anonymous page (ADR 0047) decoded UPX's hatch as part of the data before it, so the hatch's syscall ran unpatched; the sweep now resumes at the page's first fetch. In the rewrite modes, %fs look-alikes in the decompressed program's data were patched and broke its C++ exception handling; lazy anonymous text no longer patches %fs sites and the debugger runs them (ADR 0053). With threads and the text cache, a fetch fault on a page another thread had just patched went to the Sentry, which mapped the range lazily again under running threads; it now runs the fetch again (section 7). The limit of four execute breakpoints for unreached syscalls in lazy file text (ADR 0051) is not the cause, and no exact design without that limit exists on x86 for UPX's own stub page (section 3).

Branch `upx-tool`, off `windows` at 7fb623ede4. Node `platform-upx-tool-missed-syscall`.

## 1. The cause
- **Where the syscall is.** The packed `upx` has two PT_LOADs: RW at 0x400000 (file size 0x1000, memory size 0x404dd8, where the program is decompressed) and R-X at 0x805000 (the file; stub at 0x88d000). The bytes at 0x5feae4 (`0f 05 5a c3`) are not in the file. UPX's stage 2 (`make_hatch_x86_64`, `amd64-linux.elf-main.c`) writes this hatch, `syscall; pop %rdx; ret`, at `p_vaddr + p_memsz` of the decompressed text segment in anonymous memory, makes the segment read-execute, and jumps to the hatch to unmap the stub. The page is lazy anonymous text (ADR 0047), not lazy file text (ADR 0051), so it is not among the breakpoint candidates.
- **Why it was not patched.** ADR 0047 patches the whole page at its first fetch with a linear sweep from the page start. The hatch follows the data at the end of the segment: decoded from an even boundary, `00 b8 26 20 00 0f` is one instruction (`add %bh,0xf002026(%rax)`) and `05 5a c3 00 00` the next, so no syscall site was made. The hatch is the page's first fetch.
- **Why `hello_upx` ran.** Its segment ends elsewhere, and the decoder happens to be in step at its hatch.

## 2. The fix
The fetch-fault address is an instruction start for certain. It is now a forced decoder boundary of the page's sweep (`textInfo.starts`, like the reached starts of ADR 0051), and part of the text cache key. When an instruction that begins in the page below runs into the page, the boundary is that instruction's end. Pages are still patched whole, as ADR 0047 decides.

## 3. More than four unreached syscalls (not changed)
UPX 4.2.4's own stub page 0x88d000 has eight `0f 05` pairs. The walk reaches three (stage 1, +0xd7a, +0xdbc, +0xdeb). Five stay unreached: +0x433 and +0x43b past the entry (the error path, real code), +0x616 past it (compressed fold), and 0x88d293 and 0x88d4b7 (the tail of the compressed program). The page runs while the decompressor reads those bytes as data, so it must stay executable and byte-exact. NX works on whole pages, and patching changes what the decompressor reads, so the four debug registers are the only exact guard there. Re-walking at new fetch faults, rotating breakpoints, or making candidate pages non-executable all leave five candidates in one running page. The remaining exact options are single-stepping that page (it runs the LZMA decoder) or a fact the file declares. ADR 0051 stands; the fifth candidate (0x88d4b7) is not run by `upx --version` or `--best --lzma`.

## 4. Tests
- Fail first: windows-sentry-guests 48024640972 (on 60c1e0f633): `upx_tool` and `upx_tool_pack` met the tripwire at 0x5feae6 in all three legs; `hello_upx` and `upx_tar` passed. windows-platform 48025248889 (on 37806fbabc, the fix taken out): `TestLazyAnonEntryBoundary` met the tripwire at 0xb00ae6 in all three legs.
- Guests: `upx_tool` (`upx --version`) and `upx_tool_pack` (`upx -q --best --lzma` of `hello_glibc`, then run the result), required in all legs.
- Platform: `TestLazyAnonEntryBoundary`, an anonymous page whose first fetch is a syscall after `00 b8 26 20 00`.

## 5. Open: the rewrite modes
- **Symptom.** In the rewrite legs both `upx_tool` cases print `terminate called after throwing an instance of 'CantPackException'` and abort (windows-sentry-guests 48025342101). goupx fails the same way in the rewrite modes (podman-portable 48025497962). No exception handler is found, so the unwinding or its tables are damaged. Native mode patches no %fs instructions and passes.
- **Not the hatch page.** The decompressed segment (NRV2E blocks of the packed file, checked against the tripwire's bytes) has two 0x64 bytes in page 0x5fe000, both in `64 9x` (xchg, no memory operand), so neither is an %fs site.
- **Narrowed, not confirmed** (run 48043090733). `upx_plain`, the same program unpacked by `upx -d` and run as file text with its sections, passes in the rewrite legs. So the failure belongs to lazily patched anonymous text, not to this program under rewrite. `upx_tool_fsud2` (every %fs instruction through the debugger, no veneer) fails the same way, so veneer windows are not the cause; the bytes at %fs sites are. The debug log confirms page 0x5fe000 was first fetched at the hatch, 0x5feae4.
- **First confirming run void** (48048258629, diagnostic 225e752249): the %fs sites were left, but `fsFault` takes only writable-executable memory, unsure ranges and lazy file text, so each left %fs instruction met the FS tripwire (0x4b59a4 in upx, 0x43dfd3 in UPX's stage 2).
- **Confirmed** (48051450506, diagnostic 8e27f40c1c, reverted): with no %fs site of lazy anonymous text patched and `fsFault` running those that execute, `hello_upx`, `upx_tar`, `upx_tool`, `upx_tool_pack` and `upx_tool_fsud2` pass in both rewrite legs. The cause is the bytes of %fs sites changed in pages that run code. Cost, one sample each: `upx_tool_pack` 826 and 856 ms against `upx_plain_pack` (the same work from file text with sections, %fs patched) 728 and 827 ms, i.e. +13% and +4%; native 603 ms. ADR 0053 (proposed) makes it the rule: lazy anonymous text patches no %fs site and `fsFault` runs those that execute; syscalls stay patched. Fail first: windows-platform 48052109670 (on 6c359373b2), `TestLazyAnonFSData` saw `mov %fs:0x28,%rax` in data become `e9 03 ff 4f 3f cc ...` in both rewrite legs and passed natively.
- **.NET** (podman-portable 48046656176, engine with every %fs through the debugger, diagnostic 85f8ef9654): `dotnet-aspnet-home` and `dotnet-aspnet-wx-off` still exit 139 in both rewrite modes, so veneer windows are not .NET's cause either.

## 6. ADR 0053 in the workloads (head 311d48ea8f)
- **Gates green:** windows-platform 48052524875, windows-sentry-guests 48052532883, windows-runsc 48052541478, windows-fs 48052548751, windows-net 48052557005, podman-windows 48052564684 (three modes), windows-profile appspeed merge gate 48052573608 PASS 0 FAIL.
- **goupx** (podman-portable 48052582139): the build, `upx --best --lzma`, the packed program's test and its run in the build pass in all three modes. `goupx-run` (the packed Go program started again with podman run) passes natively and in rewrite-fxsave, and exits 139 in rewrite: FS tripwire at Go's `mov %fs:-8,%r14` in threads 2, 4 and 5 (0x443479, 0x469a5a, 0x44179c, 0x46b785). `engine-alive-at-end` fails in every mode on overlay's stale temp dirs after `goupx-repro-apt-upgrade`, as before the change (unrelated).
- **Why (reasoned, not yet observed):** when two threads fault on the first fetch of the same lazy page, the second found it patched and sent its fault to the Sentry, which mapped the range lazily again under threads running there. A thread whose %fs fault was in flight then met a lazy view, which `fsFault` did not take. Before ADR 0053 such instructions were patched and never faulted. Fix (517cb7789a): a fetch fault on a page another thread patched meanwhile runs again, and `fsFault` also takes lazy anonymous views. Guest `upx_go_stress` (gostress packed by UPX) reproduces it; fail-first run 48068631166 (on 3f745002d1, five iterations in the rewrite legs).
- **dotnet** (48052599326): ASP.NET fails in the rewrite modes as before (exit 139, W^X on and off); natively it serves with W^X off. ADR 0053 neither fixes nor breaks it.

## 7. The thread race (fix 517cb7789a)
- **Reproduced** by guest `upx_go_stress_again` (the UPX-packed gostress three times in one Sentry, the later runs from the text cache): without the fix 1 of 5 failed in rewrite-fxsave with the FS tripwire at Go's `mov %fs:-8,%r14` (48074173771, on 7372284fab). One run per Sentry (`upx_go_stress`) never failed (48068631166, 48071093992).
- **Fixed:** with the fix 20 of 20 passed in each rewrite leg (48077462237, on cac361692b). Its debug log showed the first part firing 8 times ("patched by another thread since the fetch faulted; fetch again") and the lazy-view case of `fsFault` never.
- **goupx** with the fix: build, pack, test, run in the build and `goupx-run` pass in all three modes, twice (48071102349, 48074250686); `goupx-repro-apt-upgrade` stays red (overlay, unrelated).

## Gates (head 83032aeeb5)
| workflow | run | result |
|--|--|--|
| windows-platform | 48026000622 | success |
| windows-sentry-guests | 48025342101 | failure: `upx_tool`, `upx_tool_pack` in the rewrite legs (section 5); native green; `jitdata_rx` known |
| windows-runsc | 48025349128 | success |
| windows-fs | 48025355644 | success |
| windows-net | 48025363304 | success |
| podman-windows, three modes | 48025371689 | success |
| windows-profile, appspeed gate=merge | 48025379525 | PASS 0 FAIL |
| podman-portable workloads goupx (hard-apps) | 48025497962 | native: build, pack, test and run pass; `engine-alive-at-end` fails on overlay's stale temp dirs, as in 48017948827 before (unrelated). Rewrite modes: `CantPackException` |
