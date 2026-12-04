# 3w: DynamoRIO inside the sandbox (spike)

Verdict: DynamoRIO does not run in the engine today, in any leg. Neither upstream 11.92 (`drrun`) nor the owner's fork through v3compat 0.1.0 (`v3compat-run`) reaches the program's first instruction.

DynamoRIO keeps its own TLS in %gs on x86-64. winstub refuses `arch_prctl(ARCH_SET_GS)` with EPERM, because %gs is the stub's Windows TEB. DynamoRIO's fallbacks (`set_thread_area`, `modify_ldt`) fail too, and its first %gs access takes SIGSEGV (exit status 40).

Supporting a guest %gs is not a small platform change. Windows resets the user %gs base to the TEB on every deschedule, as it does %fs (results 0b). A guest base that is lost reads the TEB without faulting, so there is nothing to repair it from.

The way forward runs through DynamoRIO: a fork build that keeps its TLS in %fs. Even then the mode works only in the native leg (ADR 0048, draft). The gVisor Sentry itself is not the obstacle. Under runsc on Linux both launchers run everything, `jitdata` and `jitdata rx` byte-exact included. On Linux they cost 3.4-4.5x on a CPU loop and 57-111x on javac, which confirms that translation can only be an opt-in.

Node: `platform-dynamorio-mode`. Branch `dr-spike` (workflow `dr-spike`, Sentry instrumentation `GVISOR_DRSIGNALS`). ADR 0048 (draft).

## Setup

Workflow `.github/workflows/dr-spike.yml` (push to `dr-spike`):
- **Linux job:** builds root filesystems from Debian 12:
  - `drbase`: python3, `time`, DynamoRIO 11.92 in `/opt/dr`, v3compat 0.1.0 in `/opt/v3compat`, the guests `gsprobe`, `jitdata`, `loop` and `loop_upx`;
  - `drjava`: plus OpenJDK 17;
  - `drnode`: `node:22-slim`;
  - `drchromium`: Debian's chromium;
  - `drpostgres`: `postgres:16`.

  It then runs the same commands under docker (runc) as the control.
- **Windows job:** runs them under `sentryguest -tar -sysmounts` in the three legs (native, rewrite, rewrite-fxsave), with the tripwire on (the default).
- DynamoRIO runs with `-no_ignore_syscalls`, so no syscall stays inside a code-cache fragment (v3compat ADR 0011). `v3compat-run` passes that itself.
- `podman-windows` and podman-portable were not run: the failure is in the Sentry's platform under any front end. A container would only add podman and crun around the same exec.

Runs:
- 47314277215: the DynamoRIO matrix on Windows and the runc control;
- 47328705991 and 47331994003: the signal measurements (below) and the runsc control.

## What breaks first

The same in all three legs and for both launchers (run 47314277215). `sentryguest -strace`, native leg, `drrun -- /bin/true`:

```
arch_prctl(0x1001 ARCH_SET_GS, 0x6f64bd0f8000) = -1 errno=1 (operation not permitted)
set_thread_area(...)                           = -1 errno=38 (invalid system call number)
modify_ldt(0x0, ...)                           = -1 errno=1
modify_ldt(0x1, ...)                           = -1 errno=1
<Application /usr/bin/true (1). Cannot correctly handle received signal 11 in thread 1: default action in native thread.>
```

DynamoRIO's debug build names it:
- `CURIOSITY: "arch_prctl failed on set but not get"` (`tls_linux_x86.c:490`);
- then `Internal Error: ... tls_linux_x86.c:569 DYNAMO_OPTION(heap_in_lower_4GB) && segment <= UINT_MAX`, the LDT fallback.

The probe guest `gsprobe` (ARCH_SET_GS, ARCH_GET_GS, then `mov %gs:0` and `mov %gs:0x30`):

| | runc | winstub (all legs) |
|---|---|---|
| ARCH_SET_GS | 0 | -1 (EPERM) |
| %gs selector | 0 | 0x2b |
| `%gs:0x30` | the guest's buffer | 0x800d7000: the TEB's self pointer (ADR 0043 puts the TEB near 0x80000000) |

Details:
- winstub's `addressSpace.UserModifiedGS` returns EPERM on purpose ("the trampoline uses %gs for the thread environment block"). `arch_prctl(ARCH_SET_GS)` calls it before `SetGS`.
- Had the call succeeded, nothing would apply `Gs_base` to the stub thread: only `PgFS` is loaded (`context_windows.go`). DynamoRIO would then read and write the TEB, including `gs:[0x28]`, which the trampoline uses. The EPERM is the safer outcome.
- The fork (pin `b4264d0`, 95 commits ahead of upstream, all signal, vfork, selfmod and pcache fixes) does not change the x86-64 TLS segment: `SEG_TLS` is `SEG_GS` in `core/unix/os_exports.h`. There is no option for a stolen register on x86 either; `-steal_reg` exists only for AArch64 and RISC-V.

## Fix options

1. **Guest %gs in the stub: not feasible.**
   - The trampoline, the %fs veneers (TEB TlsSlots, results 1j) and Windows' exception dispatch need %gs to be the TEB.
   - Windows reloads the user %gs base with the TEB at a deschedule. It drops %fs to 0 the same way, 20-70 times a second on a busy thread (results 0b).
   - A lost %fs base faults at a low address and is repaired. A lost %gs base silently reads the TEB.
2. **DynamoRIO TLS in %fs (fork change)**, with the program's %fs uses mangled (`-mangle_app_seg`, the default on Linux). DynamoRIO's 32-bit build already works this way, with the two segments' roles swapped (`SEG_TLS` fs, `LIB_SEG_TLS` gs). Work in the fork:
   - the x86-64 defines (`os_exports.h`, `asm_defines.asm`, `instr.h`);
   - 13 hard-coded `ARCH_SET_GS`/`ARCH_GET_GS` uses;
   - 24 files that name `SEG_GS`.

   Then:
   - **Native leg:** DynamoRIO's %fs base is applied with `wrfsbase` and repaired after a deschedule (1.1-2.2 µs a repair). Its TLS offsets are small, so a lost base faults.
   - **Rewrite legs:** DynamoRIO's code cache is RWX and runs unpatched (ADR 0030). Each %fs spill there (every indirect branch and every exit) would be one debug event, roughly 100 µs (results 0b, 122 µs). That is unusable. The rewrite legs would need the platform to rewrite %fs inside a translated process's code cache, against ADR 0030.
3. **TLS without a segment** (a stolen general register, as on AArch64): DynamoRIO has no such mangling on x86. Largest change.

Option 2 in the native leg is the only route with a bounded cost. It is a fork change; this spike changes neither repository.

Two more prerequisites follow from DynamoRIO's source (pin `b4264d0`):
- **Syscalls:** with `-no_ignore_syscalls` the code cache holds none. DynamoRIO's own syscalls are in `libdynamorio.so`'s text, which is file-backed and patched (ADR 0042). The program's syscalls run from `do_syscall` in DynamoRIO's generated code. That code is RWX while it changes and R-X otherwise (`-protect_mask 0x100`, the default), so it is patched as anonymous R-X memory (ADR 0047). With `-protect_mask 0` (v3compat's `V3COMPAT_UNPROTECTED_GENCODE`) it stays RWX and unpatched, and the tripwire would end the process.
- **Byte-exactness needs a Sentry rule.**
  - DynamoRIO maps the program's image itself, R-X and file-backed, so the Sentry patches it. DynamoRIO would then decode the patched bytes, jumps into the stub's veneers included.
  - DynamoRIO's cache consistency (`-hw_cache_consistency`, the default) makes writable code pages read-only while it has built blocks from them. A JIT's RWX page turned R-X is scanned and patched (ADR 0047).

  The Sentry would have to know a process is translated and patch nothing of the program (ADR 0048, draft).

## Numbers (Linux, GitHub runner; median of 3)

The DynamoRIO cost on the same images. These are Linux numbers, since nothing ran under DynamoRIO on Windows. runc (47314277215):

| command | native | drrun 11.92 | v3compat-run 0.1.0 |
|---|---|---|---|
| `/bin/true` | 0.00 s, 1.0 MB | 0.01 s, 4.1 MB | 0.02 s, 4.5 MB |
| `python3 -c 'print(1)'` | 0.00 s, 7.7 MB | 0.23 s, 19.3 MB | 0.37 s, 19.7 MB |
| `loop 200000000` (call and return per step) | 0.28 s, 1.4 MB | 1.25 s (4.5x), 4.6 MB | 1.26 s (4.5x), 5.0 MB |
| `java -version` | 0.02 s, 36 MB | 3.26 s, 58 MB | 1.42 s, 59 MB |
| `javac Hello.java` | 0.41 s, 82 MB | 43.0 s (105x), 135 MB | 32.2 s (79x), 137 MB |
| `jitdata`, `jitdata rx` | ok | ok | ok |

runsc, gVisor's own release on Linux (systrap, 47331994003). DynamoRIO runs inside an unmodified Sentry, so the blocker is winstub's segment handling only:

| command | native | drrun 11.92 | v3compat-run 0.1.0 |
|---|---|---|---|
| `/bin/true` | 0.00 s, 3.1 MB | 0.06 s, 8.6 MB | 0.06 s, 9.2 MB |
| `python3 -c 'print(1)'` | 0.01 s, 14.8 MB | 0.31 s, 27.3 MB | 0.44 s, 28.2 MB |
| `loop 200000000` | 0.25 s | 0.86 s (3.4x) | 0.84 s (3.4x) |
| `java -version` | 0.06 s, 208 MB | 7.24 s, 229 MB | 3.23 s, 236 MB |
| `javac Hello.java` | 0.82 s, 245 MB | 91.0 s (111x), 299 MB | 46.8 s (57x), 305 MB |
| `jitdata`, `jitdata rx` | ok | ok | ok |
| `loop_upx 1000000` (UPX 4.2.4) | ok | | |

More detail:
- v3compat's own plan has javac at 0.8 s native against 78-93 s under the client (`docs/plan.md`), so the JIT-heavy cost is DynamoRIO's, not this setup's.
- `v3compat-run` is cheaper than `drrun` on the JVM (`-disable_traces` and the fork's fixes) and dearer on python's startup (the client).
- For the same runs on Windows without DynamoRIO (wall time of `sentryguest`, including about 0.55 s of Sentry start): `/bin/true` 0.8 s, python 0.95 s, `loop` 1.1 s, `java -version` 3.3 s, javac 4.2 s.


## Signals for choosing translation (no DynamoRIO)

`GVISOR_DRSIGNALS=1` (this branch; `pkg/sentry/syscalls/linux/sys_mmap_drsignal.go`) prints one line per:
- `mmap-anon-exec`: anonymous memory mapped with PROT_EXEC;
- `mprotect-anon-exec`: PROT_EXEC set on private anonymous memory. When the memory is made read-execute (no write), the line also gives the number of `syscall` instructions a linear sweep decodes there, which is what winstub then patches (ADR 0047).

The tripwire is counted from the log. Native leg, runs 47328705991 and 47331994003 (the same counts in both):

| program | mmap-anon-exec | mprotect-anon-exec | R-X with syscalls | tripwire | ran |
|---|---|---|---|---|---|
| python3 (json, re, ssl, sqlite3) | 0 | 0 | 0 | 0 | ok |
| jitdata (RWX) | 2 (RWX) | 0 | 0 | 0 | ok |
| jitdata rx | 0 | 1 (R-X, 5 syscalls) | **1** | 0 | blob changed (as ADR 0047) |
| UPX-packed static `loop` | 0 | 1 (R-X, 0 syscalls) | 0 | 0 | **SIGSEGV** (fine on runc) |
| java -version | 3 (RWX) | 1 (RWX) | 0 | 0 | ok |
| javac | 3 (RWX) | 1 (RWX) | 0 | 0 | ok |
| node -e (loop of 1e7) | 0 | 1 (RWX) | 0 | 0 | ok |
| npm --version | 0 | 2 (RWX) | 0 | 0 | ok |
| chromium --headless --dump-dom | 0 | 1 (RWX) | 0 | 0 | SIGTRAP after 38 s (crashpad's ptrace attach got EIO) |
| postgres 16 (initdb, start, `select 42`, stop) | 0 | 0 | 0 | 0 | ok |

Reading:
- **Anonymous executable memory** fires for every JIT: HotSpot, V8 and Chromium. It says nothing about the need for translation and cannot be a trigger.
- **R-X anonymous memory with syscalls** fired only for `jitdata rx`, the case that loses data today. No real program fired it. As a trigger it would be rare and specific.
- **The tripwire** never fired. With ADR 0047 nothing reaches it except raw syscalls in RWX memory, which none of these programs has.
- **The UPX-packed binary** (UPX 4.2.4, static) crashes in the native leg, although it runs under runc and runsc. `-strace` shows:
  - `open("/proc/self/exe")`;
  - `mmap(0, 0xc2d, RW, private anonymous)`;
  - `mprotect(.., 0xc2d, R-X)`, where the sweep decodes no syscall;
  - then SIGSEGV, before the next syscall.

  So winstub fails on the first jump into a 0xc2d-byte anonymous piece that was made R-X. This is a separate platform defect, not a DynamoRIO question (suggested node below). A real packer did not fire the R-X-with-syscalls signal: its decompressor has no syscall the sweep finds at the mprotect.

## Follow-ups

- Proposed node: `platform-upx-anon-rx-segv`. A UPX-packed static binary dies with SIGSEGV in winstub (native leg) right after `mprotect` of its 0xc2d-byte decompressor to R-X; it runs under runsc on Linux.
- Signals as triggers: only "R-X anonymous memory with syscalls" and the tripwire are specific. Neither fired for Java, Node, npm, Chromium, postgres or python. Both remain unmeasured on a real program that needs translation; jitdata rx is synthetic.

## What podman-portable and v3compat would need

See ADR 0048 (draft):
- opt-in per container (annotation, flag) and per program (paths), plus a learned list keyed by content hash in the engine store;
- v3compat's release tarball pinned in podman-portable and shipped in the engine image;
- a Sentry flag for translated processes.

Recommendations for v3compat (not changed here):
- the %fs TLS build of the fork;
- app syscalls through `libdynamorio.so`'s text, or a guarantee that generated-code protection stays on;
- optionally a launch mode without the AVX2 client.
