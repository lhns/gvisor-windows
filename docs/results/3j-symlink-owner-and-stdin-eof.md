# 3j: owner of a dangling symlink, and piped stdin over the named pipe

Verdict: both bugs found by the agent-workspace workload are fixed. (1) `chown -h` of a symlink on a host folder followed the link when it opened the link's metadata stream: an NTFS symlink whose target is missing gave ENOENT, so every harness image failed to unpack. On a `cache=shared` mount (the `--share` folder) the error was swallowed. And a link's owner was never read back. The metadata stream is now the link's own, and the owner is stored and read. (2) The `--pipe-forward` named pipe was a byte pipe. go-winio gives a client `CloseWrite` only on a message pipe, so the Docker client could not send a piped stdin's EOF, and `docker compose run` (and `docker run -i` over the pipe) waited forever. The pipe is now a message pipe, as dockerd's is.

Nodes: `fs-dangling-symlink-owner`, `runsc-stdin-eof-compose`. Branch `engine-symlink-eof`.

## Bug 1: lchown of a symlink

Causes, all in the host-folder backend (`pkg/sentry/fsimpl/gofer/winhost`):

- `openMetaStream` opened `<file>:gvisor.meta` relative to the file's handle without `FILE_OPEN_REPARSE_POINT`. On an NTFS symlink (relative targets become native links when the user may create them, as on CI runners and with developer mode), NT followed the link. For a dangling link that gave ENOENT; for a live link it gave the target's stream, so the target's metadata would have been overwritten. In CI even live links gave ENOENT.
- `attrWith` answered a native link with the mount's default owner and never read its stream. A link created with another owner (`Create`) also wrote no stream.
- `setStat` (`gofer.go`) returned success in `InteropModeShared` before it checked `failureMask`, so a failed host chown looked like it worked: "silently dropped" on the share.

Fix: the stream opens (relative and by path) pass `FILE_OPEN_REPARSE_POINT`. A native link's stat takes its owner from the stream when the stream holds a symlink record. `Create` writes that record when the owner is not the default. `setStat` returns the host error in shared mode too. Emulated links (a system file with the record) already worked and are unchanged.

Tests:
- `winhost`: `TestSymlinkOwnerNative`, `TestSymlinkOwnerEmulated` (dangling, live and multi-level links: lchown, stat, lookup, a reopened mount, the target's owner and xattr untouched, owner at create).
- `gofer`: `TestVFSSymlinkOwner` (through `SetStatAt` without following, shared and watched mounts, native and emulated, a fresh mount).
- runsctest `lchown`: `chown -h` and `stat` in the guest, and `cp -a` of a tree holding a dangling symlink owned by 1000:1000 onto a `case-sensitive,cache=watched` bind mount (the store's options). It runs in its own required step as the administrator and in the standard-user suite. Busybox tar was tried first, but it restores no symlink owner at all, even on tmpfs, so `cp -a` (which lchowns) stands in.
- podman-windows step 5 (`build-apt`): an image whose layer holds `/usr/local/bin/harness -> ../lib/node_modules/h/cli.js` owned by 1000:1000 is built, saved, removed and loaded again. The load unpacks the layer through c/storage, as a pull does, and the link must stat as 1000:1000.

## Bug 2: piped stdin over `--pipe-forward`

podman-portable gives docker-compose `DOCKER_HOST=npipe:////./pipe/podman-<user>-default`, which is runsc's `--pipe-forward`. Its docker shim runs podman.exe over the unix socket (`--unix-forward`), where the half-close passes. That is why `docker run -i` through the launcher worked. The relay (`winnat.relay`) already passes a half-close on. But on a byte pipe go-winio's client conn (`*winio.win32Pipe`) has no `CloseWrite`, and the Docker client's `CloseWrite` is then a no-op: no EOF ever leaves Windows. Before the fix, `docker run -i` over the pipe hung the same way.

Fix: `winio.ListenPipe(..., MessageMode: true)`. The accepted conn and the dialing client are then `win32MessageBytePipe`, which sends `CloseWrite` as a zero-byte message and reads it as EOF. Message boundaries are not visible to either side (`ERROR_MORE_DATA` is a partial read).

Tests:
- runsctest `pipehalfclose`: the guest (`test/guests/halfclose.c`) reads a TCP connection to EOF and then answers. The test dials the pipe with go-winio, writes, half-closes and expects the answer within 20 s.
- podman-windows step 8 (`compose`): `docker run -i --rm alpine cat` and `docker compose run --rm echo cat` with `hi` on stdin, over the pipe, each with a 120 s limit.

## Runs

| what | red (before the fix) | green |
|---|---|---|
| windows-fs (winhost, gofer VFS) | [46854060631](https://github.com/lhns/gvisor-windows/actions/runs/46854060631): native lchown ENOENT for dangling and live links, shared mount 0:0 with no error | [46857168563](https://github.com/lhns/gvisor-windows/actions/runs/46857168563) (attempt 2; attempt 1 failed once in 20 repeats of `TestVFSWindowsChangesReachGuest`, a watcher test this change does not touch) |
| runsctest lchown, pipehalfclose | [46854108130](https://github.com/lhns/gvisor-windows/actions/runs/46854108130): pipe client `*winio.win32Pipe`, no answer in 20 s; lchown [46856073208](https://github.com/lhns/gvisor-windows/actions/runs/46856073208): `chown: dl: No such file or directory` | [46861244595](https://github.com/lhns/gvisor-windows/actions/runs/46861244595), all 3 legs (admin step and standard-user suite) |
| podman-windows step 8 (native) | [46854128333](https://github.com/lhns/gvisor-windows/actions/runs/46854128333): `docker run -i` and `docker compose run` both TIMEOUT after 120 s (output `hi`, never ended) | [46857269430](https://github.com/lhns/gvisor-windows/actions/runs/46857269430) and [46861273958](https://github.com/lhns/gvisor-windows/actions/runs/46861273958) (with the step 5 save/load check), all 10 steps in native, rewrite and rewrite-fxsave |

Gates on the fix (a9edf1046; later commits change only tests): windows-fs [46857168563](https://github.com/lhns/gvisor-windows/actions/runs/46857168563), windows-sentry-guests [46857181499](https://github.com/lhns/gvisor-windows/actions/runs/46857181499), windows-platform [46857245806](https://github.com/lhns/gvisor-windows/actions/runs/46857245806), windows-runsc [46861244595](https://github.com/lhns/gvisor-windows/actions/runs/46861244595), podman-windows [46861273958](https://github.com/lhns/gvisor-windows/actions/runs/46861273958), all green. The step 5 save/load check had no red run: it was added after the fix, and the bug's red runs are the three layers above.
