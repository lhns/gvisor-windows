# 3p: the flaky watcher test

Verdict: TestVFSWindowsChangesReachGuest failed about 1 time in 300 because of the test, not the watch. It stopped collecting inotify events once it had two, but a single Windows write already gives two (one for each watch). When it read the queue before the create event arrived, it failed with "create seen: false", although the create came within about a millisecond. The test now waits for the create itself: 2000 repeats, 0 failures (red before: 7 of 2000).

Checking the brief's other suspects turned up a real bug: the parked handle's deferred write time (ADR 0032). Applied after a Windows write, it hid that write from the watch and set the file's time back to the guest's older one. That is fixed too, with a deterministic test.

Node: `fs-watch-test-flaky`. Branch `fs-defects-1`.

## The flake

- **Failures seen.** Runs 46896864397 (directfs-user) and 46857168563 (repeat step). The second one's output was cut off by the step's `head -60`.
- **Baseline.** 10 shards of 200 repeats on the unchanged test (run 47099151659): 7 failures in 2000. All seven had the same signature: `inotify events: [0x2:watched 0x2:]`, then `modify seen: true, create seen: false`, in 0.45 s. The 0.4 s of that is the test's final sleep, so the event loop ended on its first pass.
- **Cause.** The Windows write to `watched` is reported 40 ms late (the watch rechecks a Modified event once, in case it was our own write). It gives IN_MODIFY on the root watch (`watched`) and on the file watch (name empty). Both are queued by the time the test sees the new size. The test then creates `created` from Windows and polls with `if len(events) >= 2 { break }`. If its first read came before the watch thread delivered the Added event, it stopped with the two modify events alone.
- **Not the watch.** The fixed test logs when each event arrived. Over the 2000 green repeats, the create was read:
  - within 1 ms of the write 1979 times;
  - within 3 ms 1986 times;
  - at the latest after 51 ms (the test polls every 20 ms).

  No overflow, no lost event, no own-change confusion was involved.
- **Fix.** The loop reads until both the modify and the create have been seen, or 2 s after the create.

## A real bug found on the way: a pending write time applied over a Windows write

- **ADR 0032.** A file's third and later writes through a parked handle leave the write time pending. It is applied when the handle closes or expires, about 1 s later: `stamp` sets it and records the file's state as our own for the watch.
- **The bug.** If a Windows program wrote the file in between, `stamp`:
  - set the time back to the guest's older one;
  - recorded the Windows state (its size, now with our time) as our own.

  The watch rechecks a Modified event 40 ms after it arrives. If the stamp landed before that recheck, the Windows write was dropped as ours, so the guest was not told: no invalidation, no inotify event. A mount that caches (cache=exclusive or watched) would keep the old size and time until something else revalidated the file. That consequence is inferred; the test shows the dropped event.
- **Test.** `TestWriteCachePendingTimeAfterWindowsWrite` makes three guest writes, then a Windows write, then applies the pending time at once (`evictWrites(true)`, as the evictor may do at any moment). Red in run 47100624642, both checks: the Windows time moved back 50 ms, and the write was not reported.
- **Fix.** `stampPending` reads the file's state through the parked handle first. It skips the pending time if the file changed through another handle since our last write: the write time is newer than the pending time, or, with a watch, the state differs from the one our last write recorded (`isForeignSig`). The Windows change then keeps its time and is reported. Our own later changes through other handles (a truncate, a pinned handle's write) also have newer times, so they are no longer moved back either.

## Runs

| run | what | result |
|---|---|---|
| 47099151659 | baseline, unchanged code, 10 x 200 repeats | 7 failures, all the signature above |
| 47100624642 | fixed test loop + new test, before the stamp fix | TestWriteCachePendingTimeAfterWindowsWrite fails (both jobs); the watcher test passes |
| 47101922926 | both fixes, 10 x 200 repeats (and the full winhost and gofer suites per shard, and directfs-user) | 2000 of 2000 pass |

## CI change

On dispatch, `windows-fs` takes `repeat` (repeats per shard, default 20) and `shards` (a JSON list, default `["1"]`). It prints every failed iteration in full and uploads the logs as `windows-fs-logs-<shard>`. When it runs from ci.yml, it does the same as before: one shard, 20 repeats.
