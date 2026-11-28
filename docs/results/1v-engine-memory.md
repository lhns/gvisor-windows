# 1v: engine memory on Windows

Verdict: the 1.4 GB of `runsc.exe` right after the Podman engine starts was free Go heap left by decoding the engine's program text for patching (about 2.4 GB allocated in the first 5 s, 105 MB of it live); allocating the decoded list once and returning the free heap a second after a large decode brings the engine to 0.2 to 0.5 GB at start and about 0.45 GB idle, with the peak down from 1.46 to 0.77 GB.

Node: `platform-windows-engine-memory`. No new design; the streaming decoder that would cut the peak further is drafted below, not built.

## How it was measured

- `runsc memdump [-free] <id> <prefix>` (`runsc/winrunsc/memdump_windows.go`), answered over the control pipe of `runsc run` only when the sandbox has `RUNSC_MEM_DUMP=1` (off by default). It writes `runtime.MemStats`, the process counters (`GetProcessMemoryInfo`), a `VirtualQuery` walk of the process summed by kind (private, image, the memory file's mapped extents, other mapped views such as the erofs image) with working set per kind (`QueryWorkingSetEx`), the memory file (size, committed extents, resident pages, used pages per memory kind: `pgalloc.HostMemoryStats`) and a Go heap profile. `-free` calls `FreeOSMemory` afterwards and writes the counters again (the floor a heap policy can reach).
- `windows-profile` jobs `engine-memory` (Windows, standard user, `tools/windows/podman/mem-run.ps1`) and `engine-memory-linux` (`tools/windows/podman/mem-linux.sh`), dispatched with `-f jobs=engine-memory`. Points: engine answers (`started`), after `podman run --rm alpine echo ok` (`first-container`), 30 s later (`idle30`). The engine runs with `-Quiet` (no debug log), as the bundle does.
- Windows roots: `erofs` (the bundle's: the image plus the memory overlay), `erofs-rewrite` (the same in the rewrite fs mode), `folder` (the image's tree unpacked, memory overlay), `folder-none` (unpacked, `--overlay2=none`: writes go to the folder; a proxy for a host-folder upper, which runsc.exe does not wire).
- Linux: the docker harness (`engine-runsc.sh`, systrap, `--overlay2=root:memory`, storage on a host folder), not the bundle's rootless runsc; the bundle's 0.4 to 0.5 GB counts every process of the user.

Runs: before the fix https://github.com/lhns/gvisor-windows/actions/runs/46194970188 (1f20f9e62), after https://github.com/lhns/gvisor-windows/actions/runs/46196107944 (616a22954; its `folder` leg did not finish, see below) and, for `folder`, https://github.com/lhns/gvisor-windows/actions/runs/46197553512.

## Numbers

`runsc.exe` working set / private bytes in MB (the stub processes add about 3 MB private each; their working set is the memory file's shared pages again). Idle before the fix is read from the dump before `-free`. After the fix the `started` value depends on whether the release a second after the last large decode has run: in the `folder` run the host counters read 513 MB and the dump 0.2 s later 218 MB.

| root, fs mode | started | first container | idle 30 s | peak WS | after FreeOSMemory |
|---|---|---|---|---|---|
| erofs, default, before | 1431 / 1373 | 1362 / 1278 | 865 / 773 | 1456 | 297 / 203 |
| folder, default, before | 1453 / 1373 | 1428 / 1325 | (dump hung) | 1474 | |
| folder-none, default, before | 1454 / 1374 | 1428 / 1316 | 930 / 810 | 1477 | 299 / 178 |
| erofs, default, after | 204 / 137 | 382 / 297 | 429 / 342 | 772 | 292 / 204 |
| erofs, rewrite, after | 241 / 171 | 468 / 383 | 484 / 396 | 766 | 315 / 226 |
| folder, default, after | 513 / 432 | 459 / 348 | 424 / 306 | 724 | 295 / 177 |
| folder-none, default, after | 516 / 430 | 466 / 345 | 437 / 314 | 764 | 299 / 176 |
| Linux docker harness: Sentry RSS (anon, memory file) | 70 (11, 20) | 83 (18, 22) | 82 (16, 22) | | |

Linux also has the gofer (13 MB) and 5 to 7 systrap stubs (47 to 67 MB RSS, mostly memory-file pages counted again).

### Where the 1.4 GB was (erofs, before, at `started`)

| share | MB |
|---|---|
| Go heap obtained from Windows (`HeapSys`) | 1362 |
| of it in use (`HeapInuse`) | 105 |
| of it free but kept (`HeapIdle - HeapReleased`) | 1209 |
| private memory that is not Go's (private commit minus Go `Sys`) | 0 |
| memory file: 27 extents committed, resident in runsc | 54, 27 |
| erofs image view: committed, resident | 637, 56 |
| executable image | 102 committed, 22 resident |
| stub processes, private | 3 |

The memory file and the overlay are small: the erofs overlay upper held 0 to 1 MB (tmpfs kind), anonymous guest memory 44 to 58 MB; the folder root adds about 70 to 80 MB of page cache (host-folder files copied into the memory file), so the root A/B changes nothing against the heap.

The heap profile's `alloc_space` at the first container: 2.6 GB, 95% of it `winstub.decodeAll` (1280 MB flat: the joined instruction list growing by `append`), its workers (510 MB: the per-chunk lists, about 12 bytes per byte of code, so about 43 MB of text decoded) and `decodeRangeSafe` (253 MB: those lists regrowing). `inuse_space` is 105 MB: the scan cache's copy of the scanned text (about 50 MB) and `MapFile`. Go's default `GOGC=100` let the heap grow to about 1.36 GB during the burst, and its background scavenger had returned 47 MB by 5 s and 646 MB by 40 s. The Loader's one-shot `FreeOSMemory` when the kernel first goes idle after start (`releaseStartupHeapWhenIdle`) had not run after the burst: at 5 s only 47 MB were returned.

## Change

- `decodeAll` (`pkg/sentry/platform/winstub/scan.go`) allocates the joined list once at the summed length of the chunk lists and drops each chunk list once joined; the chunk lists start at a third of the chunk size instead of a quarter. Same output.
- `scanCache.scan` (`patch_windows.go`): a scan of at least 1 MB of text (a cache miss) schedules one `debug.FreeOSMemory` a second later; scans during that second share it. Cached scans and small programs never trigger it.

Effect (erofs, default): allocated by `started` 2425 → 1570 MB, peak working set 1456 → 772 MB, `started` 1431 → 204 MB, idle 865 → 429 MB.

## What is left

- Peak about 0.77 GB while the engine's first programs are decoded: the decoded list of the largest text is about 12 bytes per code byte plus the decoder's garbage, and several programs start at once.
- Idle 0.43 to 0.48 GB against a floor of about 0.29: free heap from the image pull and container start that the Go scavenger returns over minutes. A release when the kernel goes idle (not only after a decode) would take it to the floor; that is a policy choice left open.
- Go's live heap floor is about 130 to 180 MB on Windows against 11 to 18 MB anonymous on Linux: about 50 MB is the scan cache's copy of the text (bounded at 256 MB), the rest `MapFile` state and the patch cache (`textCache`, bounded at 128 + 32 MB). Explained, not cut.
- The `folder` root (memory overlay on an unpacked folder): at the idle point the client of `runsc memdump -free` got no answer in 3 of 3 runs, although the sandbox wrote the whole dump in 0.1 s and its stacks at 150 s show no control-pipe request still running; the other roots answer. Not investigated further (diagnostics only; the bundle uses the erofs root).

## Draft: decode without the full instruction list

- Context: `scanText` decodes the whole text into a `[]ins` (about 48 bytes per instruction) only to find the syscall and `%fs` sites, their 3 neighbours on each side and which instructions are branch targets.
- Decision (proposed): one pass per chunk keeps a ring of the last 7 instructions, a bitmap of branch targets (one bit per code byte) and the sites with their windows; after the pass, each site's target flags are read from the bitmap. Chunks join as now, on the first instruction where a chunk's decoding meets the true stream; only the sites and windows of the unsynced prefix are redone serially.
- Consequences: the peak drops to about 1/8 of the code size plus the sites; the join logic moves into the per-chunk pass, which is correctness-critical (missed sites break programs) and needs the winstub scan tests and the acceptance in all fs modes.
