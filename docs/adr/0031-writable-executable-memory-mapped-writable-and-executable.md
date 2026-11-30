# 0031. Writable and executable memory is mapped writable and executable

- Status: Accepted (owner, 2026-11-30: first the 64 KiB window as an interim step, then this)
- Date: 2026-11-30
- Would supersede: in ADR 0030, "the window still flips between the shared memory (read-write) and the private copy (read-execute) on write and fetch faults"

## Context
- **How it works today.** Memory the guest maps writable and executable runs as an unpatched private copy (ADR 0030). The shared memory is mapped read-write. The first fetch copies a window of up to 1 MiB into a new section and maps the copy read-execute; the next write maps the shared memory back. HotSpot writes its code cache all the time: nmethods, call sites and stubs. Each switch between writing and executing is a debug event, and while one is handled every thread of the stub process stands still.
- **Measured** (results 3a; sweep run 46416871236, one runner; guest seconds and the factor over Linux runsc on the same CPU model):

  | window | native javac / jshell | rewrite javac / jshell | rewrite-fxsave javac / jshell |
  |---|---|---|---|
  | 1 MiB (today) | 95.8 (79x) / 239.9 (108x) | 31.4 (26x) / 80.8 (36x) | 33.4 (27x) / 48.9 (22x) |
  | 64 KiB | 14.4 (11.8x) / 36.0 (16.2x) | 6.5 (5.4x) / 17.5 (7.9x) | 6.4 (5.2x) / 16.9 (7.6x) |

  - At 1 MiB, the flip events' handling time is 70 to 90 % of guest time.
  - A fetch flip costs about 1 ms at 1 MiB (the copy and the new section) and 0.2 ms at 64 KiB. A write flip costs 0.1 to 0.18 ms.
  - A 1 MiB window also flips far more often, because it holds code being executed next to code being written: 149,000 flip events in native javac at 1 MiB, 22,000 at 64 KiB.
  - Native mode also repairs %fs bases that Windows drops (`repairFS`). 0.66 repairs follow each flip; the rest come from descheduling: about 42,000 per javac and 90,000 per jshell, flips or not.
  - With `-Xint` (no JIT) native javac is at 1.2x Linux runsc.
- **Why the copy no longer earns its keep.** It existed so it could be patched. ADR 0030 stopped patching it, because the JIT's data sits in the same pages.
- **Why the memory file cannot be executable today.** Its extents are sections created `PAGE_READWRITE` (`pgalloc_host_windows.go`), so no view of them can be executable.

## Decision
- **Section rights.** The memory file's extents are created `PAGE_EXECUTE_READWRITE`. That is the section's maximum protection; every view keeps its own. The Sentry's own view stays read-write, and the guest's read-only and read-write views do not change.
- **One view.** Memory the guest maps writable and executable is one view of the shared memory, mapped `PAGE_EXECUTE_READWRITE`. There are no W^X windows, no copies and no flips. `wxExec`, `wxWrite` and the `wx` fields of a view go.
- **%fs in such memory.** In rewrite mode an %fs instruction there still faults on its bare operand, and `fsFault` runs it in the thread's veneer as today. Its test becomes "an RWX view" instead of "a W^X copy".
- **What does not change.** Memory made executable without write (mmap R-X, or mprotect from RW to R-X) is scanned and patched as text, as before (node `platform-rx-anon-data-patched`).
- **Until A is approved and built.** The W^X window can drop from 1 MiB to 64 KiB (alternative C). That is a constant, not a mechanism, and it is measured.

## Alternatives
- **B. Two views of the same memory, without a copy.** The executable view is the shared memory mapped read-execute. A write fault remaps it read-write; a fetch fault remaps it back. A fetch flip then costs about a write flip (0.1 to 0.18 ms). Every flip event and every repair it causes stays.
  - Estimate at 64 KiB: native javac 13.5 s (11.1x), jshell 33.2 s (15x); rewrite javac 5.6 s (4.6x), jshell 14.3 s (6.4x).
  - It needs the same executable section rights as A, so it costs as much to build. It is slower than A in every mode, and it keeps the race below.
- **C. A smaller window only.** Measured (table above): the rewrite modes reach 10x for all four Java steps (`java -version` 8.7 to 8.9x, javac 5.2 to 5.4x, threads 4.9 to 5.0x, jshell 7.6 to 7.9x). Native mode does not: javac 11.8x, jshell 16.2x.
  - Native threads is 8.3x in one run and 13x in another (the race below).
  - `java -version` with the text cache warm: 0.26 to 0.34 s in all modes, 2.2 to 2.8x (run 46421655210).
  - Below 64 KiB the threads test gets 3 to 6 times slower (at 4 KiB, 28x native and 24x rewrite). Eight threads fault on the same small window at once. The second fault finds the window already flipped and goes to the Sentry, whose `MapFile` rwx undoes the copy.
  - C keeps that race and every flip.
- **D. Patch syscalls in the copy again.** Rejected in ADR 0030: the JIT's data is corrupted, in native mode too.
- **E. Fix only the race of concurrent W^X faults.** It is under 3 % of the X flips in javac and jshell, so it does not matter there. In the threads test at 64 KiB it is 46 to 53 % (native 4.3 s against 6.8 s between two runs), and more with smaller windows. With C it is worth fixing; with A it is gone.

## Raw syscalls and the tripwire
- **A, raw syscall exposure.** As in ADR 0030: a raw `syscall` in RWX code is unpatched and enters the NT kernel as a stub process system call. Nothing new is exposed, because the bytes that execute are the guest's own bytes, exactly as with today's unpatched copy.
- **A, tripwire.** `WINSTUB_TRIPWIRE` works unchanged. The instrumentation callback (`stubasm` `icb`) checks the return address range and the two bytes before it in whatever is mapped there, not the kind of view.
- **B and C.** The same exposure as A and as today, and the tripwire works the same way.
- **What A and B also change.** The bytes that execute become exactly the shared memory. Today a write that does not come from the guest's own instructions is not seen by the private copy until the guest's next write fault: the Sentry's `read(2)` or `process_vm_writev` into the region, or another mapping of the same memory. A and B remove that stale-copy hazard; C keeps it.
- **For the owner.** The ADR 0030 limitation stays a limitation under every option. RWX code stays unpatched so that HotSpot's data stays intact. Whether that limitation is acceptable is the owner's decision, together with the mechanism.

## Consequences
- **Expected factors over Linux runsc**, per mode (java -version / javac / threads / jshell).
  - How they were estimated: from the 64 KiB sweep, guest time minus the flip events' handling time. For native mode the range is between taking off only the 0.66 repairs that follow each flip and taking off all repairs.
  - `java -version` here is from a cold sandbox.
  - The estimate is conservative: the time Windows spends delivering and resuming the removed events outside the handler is not credited.
  - The official check is appspeed after the change.

  | | native | rewrite | rewrite-fxsave |
  |---|---|---|---|
  | A (this decision) | ~8x / 4.6 to 8x / 3.3 to 4.6x / 5.3 to 10x | ~8.4x / ~2.5x / ~2.4x / ~3.1x | ~8.6x / ~2.5x / ~2.5x / ~2.9x |
  | C only (measured) | 8.3x / 11.8x / 8.3 to 13x / 16.2x | 8.7x / 5.4x / 4.9x / 7.9x | 8.9x / 5.2x / 5.0x / 7.6x |

- **The rewrite modes** reach the limit with A for every step. In a cold sandbox `java -version` is 8 to 9x, held by first-time text patching (about 1 s), not by flips. With the text cache warm, as in appspeed's engine, it is 2.2 to 2.8x already with C.
- **Native mode with A lands between 3.3 and 10x.** Which end it reaches depends on the repairs that do not follow flips: 4.3 s per javac and 10.7 s per jshell, extrapolated from two window sizes. They come either from descheduling, and stay, or from repairs feeding each other, and go with the flips. Results 3a cannot tell these apart. If they stay, meeting the limit in native mode with a margin needs a second decision, not part of this ADR:
  - %fs base repairs that need no debug event, or
  - Java in rewrite mode on FSGSBASE CPUs. Rewrite mode beats native mode for every JIT workload measured here.
- **Removed:** the W^X window code, its view states and the race of concurrent W^X faults.
- **Risks.**
  - Defender: RWX views of pagefile sections in a debugged child process have not been tried against it. The CI that builds A has to run podman-windows, and the dev VM too.
  - Every memory file section can be mapped executable, so the stub's views are the only guard. A bug that maps a data view with execute rights would no longer fail at `MapViewOfFile3`.
- **Tests.**
  - Kept as they are: `TestWriteExecute` and the `jitdata` guest (data unchanged, %fs from RWX code right).
  - New: code that the Sentry writes into RWX memory (`read(2)` into the region) runs as written, without a guest write first.
  - New: a javaprof check that a JVM run has no `wx` events.
