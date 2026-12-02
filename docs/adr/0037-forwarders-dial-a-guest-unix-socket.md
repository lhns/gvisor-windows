# 0037. The host forwarders can dial a Unix socket in the container

- Status: Accepted (owner asked for a Unix-socket-only engine API, 2026-12-02)
- Date: 2026-12-02

## Context
- `--pipe-forward` and `--unix-forward` (ADR 0018) relayed each host connection to a TCP port of the sandbox, dialed from the NAT gateway to 10.0.2.15. podman-portable's engine therefore served its unauthenticated API on `tcp://0.0.0.0:8888`, and any container reached it at its bridge gateway (10.88.0.1:8888; podman-portable ci run 46857764270). Binding 10.0.2.15 instead still leaves it open to `--network host` containers. On Linux the API is a Unix socket, which no container reaches unless it mounts it.

## Decision
- A forward target that starts with `/` is a Unix stream socket in the root container's filesystem: `--pipe-forward=/run/podman/podman.sock:NAME`, `--unix-forward=/run/podman/podman.sock:C:\...\x.sock`. The port form stays.
- Per host connection the Sentry resolves the path from the container init's root, as root, and connects a Sentry Unix endpoint to it, like a guest `connect(2)` (`Loader.DialUnix`, `runsc/boot/unixdial_windows.go`). The relay is the existing one; half-closes pass through `Shutdown(SHUT_WR)`.
- A Unix target does not need `--network=windows-nat`.

## Consequences
- The engine needs no TCP listener; containers reach the API only through a socket they mount.
- A missing socket (engine not up yet) fails that connection only; the next one resolves the path again.
- No deadlines on the Sentry side of the relay (the relays never set them). The peer credentials of the connection are empty, as for a socket a host process opened.
