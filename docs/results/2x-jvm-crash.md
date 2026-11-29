# 2x: the JVM read its own code cache patched

Verdict: winstub patched data next to the code in HotSpot's writable and executable code cache, so the JVM crashed walking stacks; that memory now runs unpatched (ADR 0030), and Java gives the Linux output in native, rewrite and rewrite-fxsave.

Branch `jvm-crash`, off `windows` at 107f21b2a.

## Symptom

After results 2w, `javac` and `jshell` in eclipse-temurin:21-jdk got past the dynamic linker. The JVM then died with SIGSEGV in `frame::sender`, `vframeStream` or `SharedRuntime::find_callee_info_helper` (run 46255517944). In native mode jshell took about 25 min to crash, and it crashed with ADR 0029 turned off too.

## Cause

Memory mapped writable and executable at once takes the W^X path of ADR 0012:
- It starts as the shared memory, read-write.
- The first instruction fetch (`wxExec`, `pkg/sentry/platform/winstub/aspace_windows.go`) scanned a 1 MiB window from its start, patched every syscall site and, in rewrite mode, every %fs site the linear decoder found, and mapped that copy read-execute.
- A write flipped the window back to the shared memory.

HotSpot's code cache is RWX on Linux x86-64. Its pages hold code and the data that describes it: CodeBlob and nmethod headers (frame size, offsets), relocations, oops, metadata, scopes and PcDescs. The decoder takes that data for instructions. In rewrite mode every `0x64` byte on a decoded boundary is an %fs site; in native mode `0f 05` is a syscall. The patches changed those bytes in the copy, and HotSpot reads its tables back from the same addresses. A stack walk then read a wrong frame size or pc table: `frame::sender` at libjvm.so+0x575856, every time.

On x86 a page that executes can be read. So the platform cannot show different bytes to reads and to fetches, and memory without a file has no section headers that separate code from data.

## Evidence

Run [46266362857](https://github.com/lhns/gvisor-windows/actions/runs/46266362857), on 09d98512a/f9e167748, acceptance step 1 only, then the Java check (`tools/windows/podman/java-check.sh`). Diagnostic engine: `WINSTUB_WXPATCH=0` maps the W^X copy without patching it, and every rescan is logged at powers of two.

| mode | W^X patched (`-jvmdiag`) | W^X unpatched (`-nowxpatch`) |
|---|---|---|
| native | javac timeout (907 s); jshell SIGSEGV in C1 code (`asm.Frame.execute`); `-Xint` and C1-only fail too; ≥32768 rescans, 4665 sites patched | all pass (javac 91 s, jshell 146 s) |
| rewrite | every JVM SIGSEGV in `frame::sender(RegisterMap*)+0x2c6`; 16384 rescans, about 104,000 sites | all pass (javac 29 s, jshell 50 s) |
| rewrite-fxsave | the same, about 106,000 sites | all pass (javac 38 s, jshell 65 s) |

`-Xint` crashes as well, because the template interpreter and its stubs are generated into the same code cache.

## Fix (ADR 0030)

- `wxExec` copies the window and maps it read-execute **unpatched**. Flipping on write and fetch faults stays as it was. The memory file's sections stay read-write.
- `fsFault` (`fsrewrite_windows.go`): in rewrite mode the %fs base is zero, so an %fs instruction in such a copy faults on its bare operand. The debugger runs it in the thread's own veneer (`fsRunInline`), as for a ud2 site.
- Limitation: a raw `syscall` in code written to RWX memory is not supported and its effect is undefined. It enters the NT kernel with the Linux number as the NT service number. The CI tripwire ends the address space afterwards. See ADR 0030, Limitation.
- Memory made executable without write (mmap R-X, or mprotect from RW to R-X) is still scanned and patched as text. This is unchanged; see Open.

## Tests

- `jitdata` (windows-sentry-guests, `test/guests/jitdata.c`):
  - An RWX page holds a function and, after it, a blob of syscall and %fs patterns. The function runs, then the blob must be unchanged.
  - Then `%fs:0x28`, `%fs:0` and a negative static-TLS offset are loaded from RWX code and compared with the same loads in the binary's text.
  - Before the fix it failed in all three legs with `rwx: byte 32 of the blob is ff, not b8` (run [46271591727](https://github.com/lhns/gvisor-windows/actions/runs/46271591727), on a temporary revert, 6bad374c5). After the fix it passes in all three legs (run 46271874237).
- `jitdata rx` (known, not gating): the same blob in anonymous memory written and then made R-X with mprotect. It fails before and after the fix in all three legs with `rx: byte 32 of the blob is ff, not b8`. That memory is still scanned without data ranges (node `platform-rx-anon-data-patched`).
- `jit_glibc`: jit2 rewrites and reruns RWX code without a syscall; jit3 (a syscall from RWX memory) is gone.
- `TestWriteExecute` (windows-platform) is rewritten:
  - An RWX page with code, an %fs load and a fault, and data after it.
  - The data stays as written and `%fs:0x28` gives the guest's TLS value.
  - After the Sentry rewrites the page, the new code runs.
- `TestSplitSyscallWX` is removed, because W^X windows are no longer patched.
- Java check (`java-check.sh`, expected lines in `java-check.expected`): java -version; javac of `Check.java`, then a run; 8 threads on a synchronized counter and a ConcurrentHashMap; 4 threads building and dropping object graphs for 30 s in `-Xmx64m` with the same checksum each round; jshell `1+1`. Each JVM writes a crash report to /tmp, and the key parts are printed. It is required in podman-windows when `java=true`.

## Same result as on Linux

The `java-linux` job of podman-windows runs the same script with `docker run eclipse-temurin:21-jdk` on ubuntu-latest. It checks the same expected lines (job 141373955561 in run [46271736703](https://github.com/lhns/gvisor-windows/actions/runs/46271736703), success):

```
openjdk version "21.0.13.1" 2026-11-17 LTS
OK hello 86415
OK threads counter=1600000 keys=1000 sum=1600000 hash=-7694231326088809044
OK gc checksum=1485053357520624832 distinct=1
OK jshell 2
```

The values were also computed by hand beforehand: the threads hash and the gc checksum by modelling Java's long arithmetic.

## Gates

On 3deda09be (the fix):

| workflow | run | result |
|---|---|---|
| windows-sentry-guests (native, rewrite, rewrite-fxsave; `jitdata` passes in each, `jitdata_rx` fails as known) | [46271874237](https://github.com/lhns/gvisor-windows/actions/runs/46271874237) | success |
| windows-platform (three legs) | [46271713935](https://github.com/lhns/gvisor-windows/actions/runs/46271713935) | success |
| windows-runsc | [46271727419](https://github.com/lhns/gvisor-windows/actions/runs/46271727419) | success |
| podman-windows, native, rewrite, rewrite-fxsave, `java=true` (steps 1-10 and JAVA PASS), plus java-linux | [46271736703](https://github.com/lhns/gvisor-windows/actions/runs/46271736703) | success |

Later commits change only docs.

## Stage 2 baseline

Seconds per step of the Java check in run 46271736703, on hosted runners. These are first-run times; nothing was optimised.

| step | Linux | native | rewrite | rewrite-fxsave |
|---|---|---|---|---|
| java -version | 0 | 3 | 2 | 1 |
| javac Check.java | 1 | 107 | 45 | 22 |
| hello | 0 | 2 | 1 | 1 |
| threads | 0 | 10 | 8 | 7 |
| gc (at least 30 s) | 30 | 35 | 33 | 35 |
| jshell | 1 | 131 | 77 | 85 |
| whole check | | 309 | 202 | 173 |

Runs differ a lot between runners: the diagnostic run gave javac 91 / 29 / 38 s. The JIT's code cache still flips between the shared memory and the copy on every write and fetch. Native mode counted at least 262,144 rescans in one Java check (run 46266362857), each a 1 MiB copy in a debug event, which is the likely main cost. `wxExec` also still turns off the text cache for the address space (`histOK = false`), which the unpatched copy may no longer need.

## Open

- **Anonymous memory written and then made R-X by mprotect** is scanned as text without data ranges, so data there is patched (`jitdata rx`). JITs that use W^X by mprotect or a double mapping (.NET 7+, V8 with write protection) can hit what HotSpot hit. Node `platform-rx-anon-data-patched`.
- **The flip cost** (see the baseline): candidates are smaller windows than 1 MiB and an executable view of the shared memory (sections with execute rights; not done here, untested against Defender).
- **%fs in RWX code** runs through the debugger only when it faults. An offset of 64 KiB or more from a zero base that lands in mapped memory is accessed silently (ADR 0030).
