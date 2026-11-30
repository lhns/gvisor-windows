# 0031. Writable and executable memory is mapped writable and executable

- Status: Proposed (needs the owner's approval; nothing is built)
- Date: 2026-11-30
- Would supersede: in ADR 0030, "the window still flips between the shared memory (read-write) and the private copy (read-execute) on write and fetch faults"

## Context
- **The flip is the cost.** Memory the guest maps writable and executable runs as an unpatched private copy (ADR 0030). The shared memory is mapped read-write. The first fetch copies a window of up to 1 MiB into a new section and maps it read-execute; the next write maps the shared memory back. HotSpot writes its code cache all the time (nmethods, call sites, stubs), so every write phase and every execute phase is a debug event. While a debug event is handled, every thread of the stub process stands still.
- **Numbers** (results 3a, run 46409111964, per JVM run):

  | step | native | rewrite | rewrite-fxsave |
  |---|---|---|---|
  | javac, flip events | 85,000 | 42,000 | 47,000 |
  | javac, flip handling time | 51 s of 76 s | 24 s of 28 s | 30 s of 35 s |
  | jshell, flip handling time | 120 s of 174 s | 43 s of 51 s | 47 s of 53 s |
  | java -version, flip handling time | 2.9 s of 4.3 s | 2.9 s of 4.0 s | 2.8 s of 4.0 s |

  - A fetch flip costs about 1 ms, mostly the copy and the new section. A write flip costs 0.15 ms.
  - In native mode each flip also costs 1.44 %fs base repairs, each one more debug event (13 s of javac, 28 s of jshell).
  - With `-Xint` (no JIT, few flips) native javac is at 1.2x Linux runsc.
- **The copy has no purpose left.** It existed so the copy could be patched. ADR 0030 stopped patching it, because the JIT's data sits in the same pages.
- **The memory file cannot be executable today.** Its extents are sections created `PAGE_READWRITE` (`pgalloc_host_windows.go`), so no view of them can be executable.

## Decision
- **Section rights.** The memory file's extents are created `PAGE_EXECUTE_READWRITE`. That is the maximum protection of the section; each view keeps its own. The Sentry's own view stays read-write, and the guest's read-only and read-write views do not change.
- **One view.** Memory the guest maps writable and executable is one view of the shared memory, mapped `PAGE_EXECUTE_READWRITE`. There are no W^X windows, no copies and no flips. `wxExec`, `wxWrite`, the `wx` view fields and `fsFault`'s W^X check go.
- **%fs.** In rewrite mode an %fs instruction in such memory still faults on its bare operand, and `fsFault` runs it in the thread's veneer as today. The test becomes "an RWX view" instead of "a W^X copy".
- **Not changed.** Memory made executable without write (mmap R-X, or mprotect from RW to R-X) is scanned and patched as text, as before. That is node `platform-rx-anon-data-patched`.

## Alternatives
- **B. Two views of the same memory, no copy.** The executable view is the shared memory mapped read-execute; a write fault remaps it read-write, and a fetch fault remaps it back. This removes the copy: a fetch flip would cost about a write flip's 0.15 ms. It keeps every flip event and, in native mode, every repair. Estimate for javac: 37 s native (31x), 11.4 s rewrite (9.3x), 13.8 s rewrite-fxsave (11.3x). It misses 10x in two modes. It needs the same executable section rights as A, so it costs as much to build and does less.
- **C. Smaller windows.** A smaller copy costs less, but a smaller window flips more often. The 64 KiB A/B is in results 3a. Like B, it keeps the event count and the repairs.
- **D. Patch syscalls in the copy again.** Rejected in ADR 0030: the JIT's data is corrupted, in native mode too.
- **E. Fix only the fall-through of concurrent W^X faults to the Sentry.** That is 2 to 4 % of the flips: a real bug, but a small share of the time.

## Raw syscalls and the tripwire
- **A.**
  - **Raw syscall exposure.** As in ADR 0030: a raw `syscall` in RWX code is unpatched and enters the NT kernel as a stub process system call. There is no new exposure: the bytes that execute are the guest's bytes, as with today's unpatched copy.
  - **Tripwire.** `WINSTUB_TRIPWIRE` works unchanged. The instrumentation callback checks the return address range and the two bytes before it in whatever memory is mapped there (`stubasm` `icb`), not the kind of view.
- **B.** Same exposure as A and today, and the tripwire works the same way.
- **What else changes.** Both A and B make the bytes that execute exactly the shared memory. Today a write that does not come from the guest's own instructions is not seen by the private copy until the guest's next write fault: the Sentry's `read(2)` or `process_vm_writev` into the region, or another mapping of the same memory. A and B remove that stale-copy hazard.
- **Owner decision.** The ADR 0030 limitation stays a limitation under either option. Keeping RWX code unpatched is what keeps HotSpot's data intact.

## Consequences
- **Expected factors over Linux runsc**, from results 3a.
  - Method: guest time minus the handling time of the events that go. The handling time of each event is measured; native mode's repairs are scaled to the debug events left.
  - Conservative: the 8 to 15 % of guest time that Windows spends delivering and resuming events outside the handler is not credited.
  - Linux reference: this branch's runsc on another CPU. The official check is appspeed after the change.

  | step | native | rewrite | rewrite-fxsave |
  |---|---|---|---|
  | java -version (cold sandbox, includes 0.76 s of first-time patching) | 9.6x | 9.6x | 9.8x |
  | javac | 9.8x | 3.5x | 4.2x |
  | javac Check.java | 11.9x | 4.7x | 4.5x |
  | threads test | 7.2x | 4.1x | 4.3x |
  | jshell | 14.1x | 3.6x | 2.6x |

  The rewrite modes reach 10x for every step with room to spare. Native mode is at or above 10x by this conservative estimate. Its leftover is mostly the per-event residue of the 210,000 events that go, about 11 s in javac. `-Xint`, which has almost no flips, runs at 1.2x in native mode. If the residue goes with the events, native mode ends below rewrite mode, as it does without the JIT.
- **java -version.** It must be checked in appspeed's long-lived engine, where text patching is cached. With 2y's reference (0.08 s), 10x is 0.8 s; this harness puts the warm floor at about 0.4 to 0.5 s.
- **Removed.** The W^X window code, its view states and the fall-through bug of concurrent W^X faults.
- **Risks.**
  - **Defender.** RWX views of pagefile sections in a debugged child process have not been tried against Defender. The same CI that builds A must run podman-windows and the dev VM.
  - **Every extent is executable-capable.** Every memory file section can now be mapped executable, so the stub's views are the only guard. A bug that maps a data view with execute rights would no longer fail at `MapViewOfFile3`.
- **Tests.**
  - `TestWriteExecute` and the `jitdata` guest stay as they are: data unchanged, %fs from RWX code right.
  - New: code written into RWX memory by the Sentry (`read(2)` into the region) runs as written, without a guest write first.
  - New: a javaprof gate, with zero `wx` events in a JVM run.
