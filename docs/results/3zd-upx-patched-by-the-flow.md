# 3zd: UPX runs: lazy file text is patched by the flow of the code

Verdict: a UPX 4 packed program now runs in all three modes, from tmpfs and from an erofs image layer. The cause results 3x gave, that the stub copies its own patched code, was wrong. The stub decompresses stage 2 from compressed bytes in its own page. That page runs, so ADR 0047 patched all of it, including `0f 05` pairs and %fs look-alikes inside the compressed stream. Lazy pages of files without section headers or unwind information are now patched only where direct control flow from executed addresses reaches (ADR 0051). Unreached syscall candidates get hardware execute breakpoints.

Branch `upx-copy-restore`, off `windows` at f9723f2bc4. Node `platform-upx-anon-rx-segv`, retitled.

## 1. What UPX does (diagnosis runs 47824511945, 47825508991)
A debug knob dumped each lazy page before and after its patch, for guest `hello_upx` (UPX 4.2.4 over `hello_glibc`).
- **The anonymous 0xc2d-byte page is not a copy.** It shares only scattered 12 to 35 byte runs with the stub page, 701 bytes in all, not in copy order. Its bytes are stage 2 decompressed from the stub page.
- **The stale jump comes from the compressed stream.** It is the window `e9 08 cb c2 ff` of the patch at stub +0x613..+0x617, now at anonymous +0x9d. In the stub the window sits between stream control bytes (`57 5e 18 7b ed [6a 59 58 0f 05] 85 c0 79 05 1c`). In the output only 2 bytes before it and 4 after it are the same. Restoring copied patches by their context could not have found it.
- **The rewrite modes failed earlier.** There the patch also changed %fs look-alikes at +0x458, +0x490 and +0xa2f. The decompressor itself then faulted (rip 0x4f32fe) before stage 2 ran.
- **The ADR 0042 data test is no fix either.** With the page as one unsure range (`WINSTUB_LAZYUNSURE=1`), the test left the four stream sites alone. It also left real stage-1 syscalls at 0x4f34e2 and 0x4f3524, between UPX's copyright and `/proc/self/exe` strings, so the tripwire ended the process.

The knobs are removed.

## 2. The rule (ADR 0051)
- **The mm flag.** mm passes `file` to `MapFileLazy` for mappings with `TextData.Lazy`. Anonymous memory keeps ADR 0047.
- **The walk.** winstub keeps the mapping's original bytes. It walks them from each fetch-fault address, accumulating over faults. It follows direct jmp, jcc and call targets. It takes a call's fall-through only if the callee reaches a ret; UPX calls over strings.
- **The patch.** A page is patched with only the reached sites. The reached runs are forced decoder boundaries and part of the text cache key, and no window touches unreached bytes. Pages patched earlier are patched again from the original bytes when the walk reaches more of them.
- **Unreached %fs.** An unreached %fs instruction runs through `fsFault` in the rewrite modes, and natively as it is.
- **Unreached syscalls.** Up to four unreached `0f 05` pairs in patched pages, ranked by odd instructions around them, get execute breakpoints (DR0 to DR3, which winstub did not use) in every thread. A hit is parked as a syscall, like a ud2 site. More than four are logged once.

On the dumped stub page (`TestWalkUPXStub`, `testdata/upx424_stub_page.bin`), the walk from the entry 0x2c0 reaches the stage-1 syscalls at +0x4e2, +0x524 and +0x553. It reaches none of +0x616, +0x458, +0x490 and +0xa2f. The error path at +0x433 and +0x43b (write "PROT_EXEC|PROT_WRITE failed." and exit 127) is reached by no direct flow. Its label `msg_SELinux` has no reference in UPX 4.2.4's `amd64-linux.elf-entry.S`. The stub page's four unreached pairs (+0x433, +0x43b, +0x616, +0xaf9) take the four breakpoints.

The error path cannot be driven from a guest. Sweeping `ulimit -v` gave exec ENOMEM up to 9179 KB and a clean run from 9184 KB. In between, the stub's unchecked first mmap fails and the program dies with SIGSEGV at 0x4f3347, which is UPX's own behaviour. The breakpoint path is covered by `TestWalkLazyFile`: a syscall reached only through `lea; jmp *%rax` returns its result through the breakpoint.

## 3. Tests
- Unit: `TestWalkSynthetic` (call over a string, call then pop, both arms of a jcc, bounds), `TestWalkIncremental`, `TestWalkUPXStub`.
- Platform: `TestWalkLazyFile` covers three cases: a syscall reached directly, one reached indirectly through a breakpoint, and compressed-looking data in the running page, which stays byte-identical. `TestWalkLazyFSIndirect` covers an %fs load reached only indirectly, run by `fsFault` in the rewrite legs.
- Fail first: windows-platform 47833623037 ran the tests before the feature was wired in. `TestWalkLazyFile` got SIGSEGV instead of a syscall result, and `TestWalkLazyFSIndirect` failed in the rewrite leg. `hello_upx` failed in all legs before (47824511945, and 47356894764 on `windows`).
- Guests: `hello_upx` is required in all three legs, from the tmpfs file and from the rootfs tar (`upx_tar`). `jit_glibc`, `jitdata` and `jitdata rxpage` stay green, and `jitdata rx` stays known.
- Image layer: windows-runsc packs `hello` with UPX into the erofs image, and the runsctest case `erofsupx` runs it in all three legs.

## Gates (head 6622c108c0)
| workflow | run | result |
|--|--|--|
| windows-platform (three legs) | 47840117086 | success |
| windows-sentry-guests (`hello_upx`, `upx_tar` required in all legs) | 47838008670 | success |
| windows-runsc (`erofsupx` in all legs; on abdd2370a4, later commits change only the guests workflow) | 47835556448 | success |
| windows-fs | 47840070720 | success |
| windows-net | 47840082357 | success |
| podman-windows, native, rewrite, rewrite-fxsave | 47840093055 | success |
| windows-profile, appspeed and pgstart | 47840104709 | stage2-check 0 FAIL (CPU-loop ratio 0.84 to 1.05) |

## Open
- A section-less file with more than four syscalls reached only indirectly dies on the tripwire when one beyond the four runs. Data that a walk reaches (bytes after a call that returns but whose return address is skipped) is patched.
- A thread that waits in the Sentry when the breakpoints change gets them when it is answered.
