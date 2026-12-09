# 0057. The gateway's services API answers only the sandbox's own sockets

- Status: Accepted (owner, 2026-12-09)
- Date: 2026-12-09

## Context
- **The windows-nat gateway serves Podman's machine forwarder API at 10.0.2.2:80** (`runsc/boot/network_winnat.go`). `expose` opens a `127.0.0.1:<port>` listener on the host that relays into the sandbox, and `unexpose` closes one. podman-portable's engine calls it for every `-p` (`/etc/containers/podman-machine`).
- **Every container reached it.** A container could open host loopback listeners on any free port (port squatting, catching localhost clients of a service that is not up yet) and close other containers' published ports. Measured by the podman-portable isolation probes (`fwd` group, run 48324212038) on the Linux engine and all three Windows modes: a bridge container got HTTP 200 for both calls, a host listener opened, another container's published port closed, and a later `podman run -p` of the squatted port failed. Audit 2026-12-08, row 4. v0.7.0 has the same handler.
- **Source-IP filtering cannot tell them apart.** netavark masquerades container traffic to eth0's 10.0.2.15, the engine's own address.
- **Podman's client cannot carry a secret.** `libpod/networking_machine.go` posts plain JSON to `http://gateway.containers.internal/services/forwarder/...` with no header, token or socket option, so a token needs a Podman patch or an in-guest shim.
- **A listener on the root namespace's loopback** (with `/etc/hosts` pointing gateway.containers.internal at it) would also exclude containers. It needs a coordinated engine-image change and holds port 80 in the engine's namespace, where a host-network container may want it.

## Decision
- **The gateway serves GatewayIP:80 only for a flow that a socket of the guest stack itself opened,** that is, the sandbox's root network namespace: the engine's Podman, its helpers and host-network containers. Any other flow is reset at the SYN.
- **The test is the guest stack's demuxer:** at the SYN, the root stack must hold a TCP endpoint whose ID is exactly the mirrored 4-tuple (10.0.2.15:sport to 10.0.2.2:80). This works because:
  - Every nested namespace (each container) has a stack of its own (`inet.NewNamespace`, `CreateStack`).
  - A forwarded or masqueraded flow has only a conntrack entry in the root stack, never a transport endpoint.
  - The match must be exact. The demuxer falls back to listening and wildcard endpoints, so the endpoint's full ID is compared. Otherwise a container could use the source port of a root-namespace listener.
- A spoofed source (a privileged container sending from 10.0.2.15) fails the same test, and it could not complete a handshake anyway: the SYN-ACK goes to the root stack.
- **Nothing changes for Podman or the engine image.** The check sits in winnat (`fromGuest`), next to the dispatch to `GatewayHTTP`.

## Consequences
- **Host-network containers (`--network host`) keep the API.** They share the engine's namespace, so no in-sandbox check can tell them from the engine; only a secret could. This matches their trust on Linux, where a host-network container binds host ports directly; the owner accepted it (2026-12-09). The probes record it as an info row. Excluding them would need a Podman patch.
- **The check depends on netstack internals:** the demuxer lookup and `tcp.Endpoint.Info`. `TestGatewayHTTPGuestOnly` covers the engine's own socket, a masqueraded container, and a container that uses a guest listener's port. The isolation probes cover the real engine.
- **A rare clash fails closed.** If NAT ever remapped the engine's own source port, its request would be reset (a failed publish), never let through.
- **Measured with the fix** (podman-portable isolation-probes 48329375985, Linux engine and three Windows modes): no gaps against Linux Podman. Containers on the default and user networks, with a guest listener's source port, and a `podman build` RUN step get no listener; published ports stay. `--network pasta` and `slirp4netns` are refused by the engine's rootful Podman, so they are no path. gvisor-windows ci 48327357538 and windows-net 48329499276 pass `TestGatewayHTTPGuestOnly` and `TestFromGuestExactMatch`.
- **UDP and other gateway ports are unaffected.** Only GatewayIP:80 is the API; everything else is plain NAT.
