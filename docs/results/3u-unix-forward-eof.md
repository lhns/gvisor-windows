# 3u: The unix socket forward lost a client's end of input

Verdict: `docker run -i --rm alpine cat` through podman-portable's docker shim sometimes printed its input and then never ended (acceptance step 8, about 3 of 16 legs on 2026-12-03, all three modes). The cause was on the host. On Windows AF_UNIX, a receive that is already waiting when the peer shuts down its sending side is sometimes not woken. A new receive sees the EOF at once. This happened with Go's overlapped reads, and also with a plain blocking `recv`.

runsc's `--unix-forward` therefore never passed the podman client's half-close (its stdin EOF) to the guest. Podman's attach kept waiting for more input, `cat` kept running, and the client waited for the attach to end. The relay stayed blocked even after the client was killed. `winnat.ListenUnix` now serves the socket with blocking calls, and a read polls the socket every 200 ms before it receives (`WSAPoll`), so a lost wake-up costs at most 200 ms. The named pipe forwarder was never affected.

Nodes: `runsc-unix-forward-eof` (this fix), `platform-docker-run-hang-clean-machine` (most likely the same hang, see below). Branch `stdin-hang`.

## Repro

Workflow `podman-stdin-loop` (dispatch only) runs `tools/windows/podman/stdin-loop.ps1` per mode and client path:
- each job runs `run -i --rm alpine cat` 200 times, with stdin from a file holding `hi`, and a 45 s timeout per run;
- the engine is started with `start-engine.ps1 -GuestSocket`, which serves `/run/podman/podman.sock` and forwards that, as podman-portable does (ADR 0037);
- the arms are `podman-unix` (podman.exe over the forwarded unix socket: what the launcher's docker shim runs), `docker-pipe` (the docker CLI over the named pipe) and `podman-unix-tcp` (as `podman-unix`, with guest TCP port 8888 as the forward's target);
- the docker CLI cannot dial unix sockets on Windows ("protocol not available"), so there is no docker-over-socket arm.

On the first hang the script writes the Sentry's goroutines (`runsc memdump -stacks`), `runsc ps` and `podman ps -a`. At the end it sends SIGQUIT to the engine, so podman's goroutines land in its log.

Red, run 47165350492 (before the fix):

| arm | native | rewrite | rewrite-fxsave |
|---|---|---|---|
| podman-unix | 3 hangs in 29 runs | hangs (the job stops after 3) | 3 hangs in 19 runs |
| docker-pipe | 0 in 200 | 0 in 200 | 0 in 200 |

What a hang looked like:
- `podman ps` showed the container still running;
- podman's `HTTPAttach` stdin copy was still reading the hijacked connection;
- in runsc, the relay's copy from the host connection was waiting in `internal/poll.(*FD).Read` (`pkg/tcpip/winnat/tcp.go:108`), and still was more than a minute after the client had been killed.

Each hang left one more such relay behind.

## Which wake-up was lost

A temporary watchdog (run 47168312369) took over reads of the forward that had waited 8 s. It peeked at the socket with an overlapped `MSG_PEEK` through its own event, so the completion did not go through Go's port. Then it set a read deadline and logged what the next read returned.

For the stuck connections the peek found EOF at once (`peek done at once n=0`), and the read issued again returned `EOF` immediately. The provider reports IFS handles, so FILE_SKIP_COMPLETION_PORT_ON_SUCCESS is not the explanation. The waiting read missed the shutdown, 8 to 14 times per 200 runs in each mode.

With guest TCP 8888 as the target, the same host code lost nothing in 600 runs. The guest socket answers faster, which probably changes the timing on the host side. The mechanism inside Windows is not known.

The first fix replaced Go's overlapped reads with blocking `WSARecv` on threads. Its unit test failed at iteration 66 of 2000 (`TestUnixHalfCloseEOF`, windows-net run 47174236649): "the server saw no EOF within 5 s". So a blocking receive loses the same wake-up.

## Fix

`pkg/tcpip/winnat/unixhost_windows.go`, used by `runsc/winrunsc/unixforward_windows.go`:
- sockets created with `WSASocket` and `WSA_FLAG_NO_HANDLE_INHERIT`; `accept` through ws2_32; inheritance also cleared on each accepted socket, so the platform's stub processes cannot keep a connection open;
- each read first waits for the socket to become readable with `WSAPoll(POLLRDNORM)`, 200 ms at a time, and receives only then; each poll asks the socket again, so it sees an EOF that a waiting call missed;
- writes are blocking `WSASend`; `CloseWrite` is `shutdown(SD_SEND)`; `Close` is `closesocket` and ends the calls blocked in other threads with `net.ErrClosed`.

Tests in `unixhost_windows_test.go` (windows-net):
- `TestUnixHalfCloseEOF`: 2000 runs of data then half-close, each reaching EOF within 5 s;
- `TestUnixCloseUnblocksRead`;
- `TestUnixRelayKilledClient`: a client process killed while it sends ends the relay within 5 s;
- `TestUnixIdleReadCPU`: a read waiting 5 s on an idle connection used 0 s of measurable process CPU.

Green, windows-net run 47190983338.

## Green

- Loop: run 47199637035 (success).
- Gates: windows-runsc 47199728859, windows-sentry-guests 47199735139, podman-windows (3 modes) 47199741923 (all success).
- podman-portable ci with the pin, 3 modes × 3 runs: 47199959567 (success).

## The clean-machine hang

`platform-docker-run-hang-clean-machine` (podman-portable run 46514590915) was a `docker run` through the launcher that did not return for 35 minutes. Its client was podman over the unix socket, the same path as here. Its engine log was not kept, so this is not proven. The node is closed as most likely the same defect and reopens if the hang comes back.
