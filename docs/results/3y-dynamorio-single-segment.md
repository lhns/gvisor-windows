# 3y: DynamoRIO with all TLS in %fs runs in the native leg, byte-exact

Verdict: the owner's DynamoRIO fork, built with a new option `SINGLE_SEGMENT_TLS`, runs programs inside the engine's native leg with the tripwire on. That covers `/bin/true`, python3 (with a thread and a subprocess), `jitdata` and `jitdata rx` (byte-exact), `java -version` and `javac`. The program's memory is not patched, so `jitdata rx` keeps its bytes: without DynamoRIO the same leg patches them.

The debug build is the exception: in the sandbox it dies of SIGFPE at exit (open, below). The rewrite legs refuse the exec cleanly with ENOEXEC. The fork's default build (v3compat's) is unchanged against its base commit: the same test subset passes (31/31), the same 54 `%gs` instructions appear, and its times under runc and runsc match.

Speed in the native leg is about what 3w measured on Linux:
- the CPU loop costs 3.4x;
- python startup goes from 0.13 s to 0.69 s;
- `java -version` from 1.4 s to 4.1 s;
- `javac` of one class from 2.1 s to 49 s (23x; 47x under runc, where the baseline is faster).

This is the engine mechanism and the DynamoRIO option only. The user-facing mode (selection, packaging, launcher; ADR 0048) is paused (owner, 2026-12-04).

Node: `platform-dynamorio-single-segment`. Branches: lhns/dynamorio `single-segment-fs` (from `rebase-master-20261110`), gvisor-windows `dr-fs`. ADR 0049 (Proposed).

## The DynamoRIO option

`-DSINGLE_SEGMENT_TLS=ON` (Linux x86-64 only, off by default). It solves the two problems 3w found: DynamoRIO's %gs, and syscalls that the Sentry cannot see.

**One segment.** Each thread gets one mapping laid out as `[private libraries' static TLS | TCB | DynamoRIO's os_local_state_t]`. %fs points at the TCB both while DynamoRIO runs and while the code cache runs.
- Every DynamoRIO TLS access, generated or C, adds `DR_TLS_SEG_OFFSET` (0x1000; 0 in the default build).
- The private libraries' TLS is the same %fs, so `os_should_swap_state` is false and no segment is swapped at cache entry or exit.
- The program's own %fs and %gs are emulated:
  - `arch_prctl(SET/GET_FS/GS)` is handled before the syscall and never reaches the kernel;
  - the program's %fs/%gs operands are already mangled (`mangle_app_seg`);
  - `clone(CLONE_SETTLS)` has the flag removed. The new thread's TLS base goes through the clone record, and the flag is restored in both parent and child.

**Syscalls from DynamoRIO's text.** The generated `do_syscall` and `do_clone_syscall` routines jump to two stubs in `libdynamorio.so`'s `.text`. Each stub is a 5-byte nop, `syscall`, and an indirect jump back.
- The nop gives the platform's patcher room for a relocation.
- The pc after the syscall (stub + 7) replaces the generated routine's own wherever DynamoRIO checks it: signals, restarts, `in_generated_routine`.
- `-no_ignore_syscalls` is forced, so no program syscall stays inline in a fragment.

**The note.** `libdynamorio.so` carries an ELF note: name `gVisor`, type 1, no descriptor (ADR 0049). The default build has no note.

Commits on `single-segment-fs`:

| commit | change |
|---|---|
| 4280650 | the option |
| 8992818 | build fix (cast) |
| 1ab6a43 | build fix (unused variable under -Werror) |
| 6fcc995 | the raw TLS spill encodings in `emit_utils.c` used `TLS_SEG_OPCODE` = gs; now fs under the option. Before it, every program crashed in its first fragment, on the host too. |

What stays on %gs: three to four `mov %gs, reg` selector reads in rarely used paths:
- release: `thread_set_self_mcontext`, `os_forge_exception`, `tls_get_fs_gs_segment_base`, `tls_handle_post_arch_prctl`;
- debug: `read_thread_register`, `thread_set_segment_registers`.

A selector read is not a %gs-based memory access and does not touch the Windows TEB. No `arch_prctl(SET_GS)`, `set_thread_area` or `modify_ldt` is issued (strace on the host, below).

## The engine mechanism

Branch `dr-fs`, commit ef138d97e5. ADR 0049 has the design.
- The loader looks for the note on the initial executable. With it, the address space is marked translated, with the translator file's identity.
- In `mapFileLocked`, every executable mapping of a translated process that is not the translator's file goes to `MapFileUnpatched`. winstub maps it as a section at the requested protection, with no scan and no patch. A `raw` flag keeps it out of the text cache, journal and repair paths.
- The translator's text is patched as usual. That includes DynamoRIO's own syscalls and the two stubs.
- In rewrite mode the loader refuses the exec with ENOEXEC and a log line.

`go test ./pkg/sentry/mm/elfdata/` passes. The first test version had note names without their NUL (namesz 6), which the parser rightly rejects; fixed in 397f3e794c.

## Setup

Workflow `.github/workflows/dr-fs.yml` (push to `dr-fs`).

**Linux `dr` job, ubuntu-22.04.** It builds the fork four ways:

| build | option | commit | tests |
|---|---|---|---|
| `ss-rel` | on | `single-segment-fs` | yes |
| `ss-dbg` | on, debug | `single-segment-fs` | no |
| `def-rel` | off: v3compat's build | `single-segment-fs` | yes |
| `base-rel` | off | 3acfae0, the base commit before this work | yes |

On each build the job runs:
- the gates (note, %gs in `.text`, the stub's bytes, strace of segment syscalls);
- host runs;
- a DynamoRIO test subset: clone, fork, vfork, execve, exit, thread, signal, sigaction, rseq, pthreads; 31 tests.

**Linux `rootfs` job.** Debian 12 root filesystems:
- `drbase`: `/opt/dr` = `ss-rel` plus `ss-dbg`'s `lib64/debug`, `/opt/drdef`, `/opt/drbas`, python3, `time`, `jitdata`, `loop`;
- `drjava`: plus OpenJDK 17.

As the control, the job runs the same commands under docker with runc and with runsc.

**Windows job.** `sentryguest -tar -sysmounts`:
- the native leg with the tripwire on (the default), 3 repetitions;
- the rewrite and rewrite-fxsave legs, where a refusal is expected.

Times are `/usr/bin/time` inside the guest (elapsed, max RSS), median of 3.

Runs (all on DynamoRIO 6fcc995):
- 47361095269: the Windows numbers and host gates below;
- 47367740981: adds the base-commit build, the refusal line and a debug run without logging. It gives the Linux control tables. Its Windows numbers are close to the first run's: `dr javac` 49.6 s, `dr loop` 0.83 s, `dr java -version` 4.15 s, `dr python` 0.59 s against 0.69 s.
- 47378139831: the debug build under runc and runsc and the debug log.
- 47378141182: the repository's standard Windows CI (`ci`: platform, sentry, fs, net, runsc, podman, release) dispatched on `dr-fs` at e8a15be526, which includes the engine change: all green.

## Host gates (Linux, run 47361095269)

| | ss-rel | ss-dbg | def-rel |
|---|---|---|---|
| note | `gVisor`, type 1, size 0 | same | none |
| `%gs` instructions in `.text` | 4, all selector reads | 3, all selector reads | 54, %gs-based loads and stores |
| stub bytes | `0f 1f 44 00 00` `0f 05` `ff 25 ...` | same | none |
| strace, `drrun true` | `ARCH_GET_FS` 2, `ARCH_SET_FS` 2 | `ARCH_SET_FS` 4 | `ARCH_SET_GS` 1, `ARCH_GET_GS` 4, `ARCH_SET_FS` 5 |
| strace, python with a thread | `ARCH_SET_FS` 7, no GS | `ARCH_SET_FS` 9, no GS | `ARCH_SET_GS` 6 |
| host runs (true, python, jitdata, jitdata rx, loop) | all pass | all pass | all pass |
| test subset | 31/31 | not built | 31/31 |

`base-rel` (run 47367740981) has the same 54 `%gs` instructions, no note, and also passes 31/31.

The two `ARCH_???` EINVAL calls and one SIGILL plus one SIGSEGV appear in every build: DynamoRIO's start-up probes.

## Native leg (Windows, run 47361095269)

Every release-build case passed with the tripwire on:

| case | without DynamoRIO | under DynamoRIO | factor |
|---|---|---|---|
| `/bin/true` | 0.02 s, 3.8 MB | 0.09 s, 9.7 MB | |
| `python3 -c 'print(1)'` | 0.13 s, 15.3 MB | 0.69 s, 30.8 MB | 5.3x |
| python with a thread and a subprocess | | prints `1`, `0` | |
| `jitdata` | ok | ok | |
| `jitdata rx` | **`rx: byte 32 of the blob is ff, not b8`** (patched) | ok | |
| `loop 200000000` | 0.26 s, 3.9 MB | 0.88 s, 8.8 MB | 3.4x |
| `java -version` | 1.39 s, 81 MB | 4.10 s, 106 MB | 2.9x |
| `javac Hello.java` | 2.10 s, 136 MB | 48.8 s, 192 MB | 23x |

`jitdata rx` is the point of the experiment. The same leg patches the program's bytes without DynamoRIO and leaves them exact with it.

The `WINSTUB_TRACE` run of `drrun -- /bin/true` patched three texts:
- `drrun`'s own loader and libc, before it execs `libdynamorio.so`; drrun is not translated;
- one 1 MB text with 9 syscalls (5 relocated, 3 ud2, `sysLeft:0`), the size of `libdynamorio.so`'s `.text`.

All the program's executable mappings went through `MapFile ... sec` with no `text` patch line. No tripwire fired in any case.

**Debug build: open.** The debug build dies of SIGFPE at exit, only in the sandbox (run 47378139831):
- `drrun -debug -- /bin/true` runs the program to the end (`<Stopping application /usr/bin/true>`), then DynamoRIO is killed by signal 8.
- With `-loglevel 1 -logdir /tmp` the log ends at `Thread 2 KSTATS {`. The crash is in the dump of the per-thread timing statistics (KSTATS, debug builds only), after the program has finished.
- The same image under runc and under runsc exits 0.

The cause in the sandbox's timer or CPU information was not looked for.

The debug build also reports `<curiosity: rex.w on OPSZ_6_irex10_short4!>`. It does so under runc and runsc too, so it comes from Debian 12's binaries, not from patched bytes.

## Rewrite legs

`/bin/true` alone passes in both rewrite legs. `drrun -- /bin/true` and `drrun -- python3` fail at once (0.7 s wall) with drrun's `ERROR: unable to inject: exec of |(null)| failed`: the exec of `libdynamorio.so` got ENOEXEC. The Sentry logs:

```
W elf.go:599] /opt/dr/lib64/release/libdynamorio.so carries the translator note but the platform runs in rewrite mode; translated processes need the native leg (FSGSBASE)
I elf.go:665] Error loading binary: exec format error
```

## Linux control

The Linux control columns:
- none: without DynamoRIO;
- `ss`: the option on;
- `def`: the option off;
- `base`: the option off, at the base commit.

runc:

| case | none | `ss` | `def` | `base` |
|---|---|---|---|---|
| `loop` | 0.30 s | 1.30 s | 1.31 s | 1.29 s |
| python | 0.00 s | 0.23 s | 0.23 s | 0.23 s |
| `java -version` | 0.02 s | 0.94 s | 0.98 s | 0.99 s |
| `javac` | 0.41 s | 19.2 s | 21.7 s | 21.3 s |

`jitdata` and `jitdata rx` pass.

runsc:

| case | none | `ss` | `def` | `base` |
|---|---|---|---|---|
| `loop` | 0.29 s | 1.31 s | 1.32 s | 1.31 s |
| python | 0.02 s | 0.40 s | 0.39 s | 0.39 s |
| `java -version` | 0.08 s | 2.92 s | SIGSEGV, 3/3 | SIGSEGV, 3/3 |
| `javac` | 0.91 s | 55.9 s | SIGSEGV, 3/3 | SIGSEGV, 3/3 |

Medians of 3, run 47367740981.

The default build at the base commit crashes the JVM under runsc too, so the crash is not from this branch. With the option on, the JVM runs. This was not investigated further; 3w ran DynamoRIO 11.92 and v3compat 0.1.0 there, not this base. Otherwise the default build matches the base build in every column, and the option costs nothing measurable on Linux.

## Limits

- **Not supported under the option:**
  - Go programs run natively (they need the %fs swap);
  - detach;
  - the AMD %gs-selector workaround;
  - `int 0x80` syscalls (they stay in generated code).
- **`rdfsbase`/`wrfsbase` in program code** are not mangled. A program using them sees DynamoRIO's base.
- **`fork` with `CLONE_SETTLS`** is unusual and only flagged (`ASSERT_CURIOSITY`).
- **A thread created with `CLONE_SETTLS`:** the kernel never sees the flag. The child's program TLS base comes from the clone record, and the flag is put back in the registers the program sees. The clone and pthread tests, threaded python and the JVM run through this path.
- **Clients:** a client library and its extensions (`libdrmgr`, ...) are other files, so they are mapped unpatched. A raw syscall in their own text would meet the tripwire. Only `drrun` without a client was run (ADR 0049, open).
- **Merge obligation:** ADR 0047's per-page patching of anonymous memory (branch `platform-leftovers`) must skip translated address spaces when it is merged.
- **Which syscall sites got ud2:** in `libdynamorio.so`'s text, 3 of 9 syscall sites were patched with ud2 rather than relocated. The stubs were shaped for a relocation (the nop before `syscall`), but the trace does not name the sites. If a stub is among the three, every program syscall takes the trap path, which would inflate the `javac` number.
