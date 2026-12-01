# 0033. The free heap is returned when the Sentry is quiet

- Status: Proposed (the owner asked for an idle release on 2026-12-01; this trigger, on by default, is for the owner to accept)
- Date: 2026-12-01

## Context
- The Go runtime keeps freed heap and returns it to Windows over minutes. After seven postgres starts an engine in rewrite-fxsave held 1.0 GB of working set 30 s later, about 310 MB of it free Go heap not yet returned (docs/results/3h-idle-memory.md). A one-shot `FreeOSMemory` brings it to 0.63 GB.
- Upstream's release (`releaseStartupHeapWhenIdle`) waits for the kernel to be idle for 250 ms, once, after the start. An engine's kernel never gets there: its guest programs wake several times a second (a podman thread in a 90 ms futex wait, an epoll wait with a timeout), so both that waiter and a 5 s variant of it stayed in their timed wait for minutes (stack dump of run 46658263060).
- At rest the Sentry allocates about 0.25 MB/s (5 MB in 20 s of idle); while containers start it allocates about 400 MB/s.

## Decision
- Every 5 s (`RUNSC_IDLE_HEAP_RELEASE`, seconds; 0 turns it off) the Sentry reads two runtime metrics (no stop of the world): bytes allocated and free heap not yet returned.
- A window with at most 1 MB/s allocated is quiet. After two quiet windows in a row, if at least 32 MB of free heap is held, `FreeOSMemory` runs once. The next release waits until a busy window has passed.
- Windows only (`runsc/boot/idleheap_windows.go`), started by `winrunsc` after the container runs.

## Consequences
- An engine returns its free heap 10 to 15 s after the last container work. After seven postgres starts the working set 30 s later was 0.51 GB instead of 1.01 GB (rewrite-fxsave), and 0.54 instead of 0.63 GB natively; after the alpine workload, 0.31 to 0.33 GB instead of 0.44 to 0.48 GB.
- The heap that a later burst needs is faulted in again. pgstart, fsync and two appspeed runs showed no difference beyond run-to-run spread with the release off (results 3h), but none of their rows ran right after a release (back-to-back starts never give 10 s of quiet), so the cost of the first container after a quiet period is not measured.
- Work that is busy without allocating in the Sentry (a guest CPU loop, a guest blocked on the disk) counts as quiet: such a period gets one release, and then none until the Sentry is busy again.
- What the release cannot return is the live heap (the scan and patched-text caches, dentries: 160 to 400 MB after the pg starts) and the memory file's committed extents (200 to 260 MB for about 110 MB in use). Those are separate levers.
