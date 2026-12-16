# 0063. Guest mount destinations are compared as slash paths on Windows

- Status: Accepted (owner, 2026-12-15)
- Date: 2026-12-15

## Context
- `podman run --device /dev/fuse` failed on the Windows engine with `stat /dev/fuse: no such file`; the Linux engine and Podman pass the device (podman-portable feature sweep, node engine-win-device-fuse).
- The Windows engine's `/dev` held only the spec's six nodes (sweep `device-engine-dev`, workloads 49513390508). The debug log of 49515652281 shows why: `/sys`, `/dev` and `/proc` were each mounted twice, once from the spec and once as runsc's "mandatory" mount, and the spec's tmpfs `/dev` was mounted over the Sentry's dev filesystem.
- `compileMounts` (runsc/boot/vfs.go) recognises the spec's `/proc`, `/sys`, `/dev`, `/dev/pts` and `/sys/fs/cgroup` with `filepath.Clean(m.Destination)`. On Windows that returns `\dev`, so no case matched: the spec's `/dev` was not turned into the dev filesystem (which creates a node for every registered device, fuse included), and the mandatory mounts were added again.

## Decision
- `compileMounts` cleans destinations with `path.Clean`: they are guest (Linux) paths on every host.

## Consequences
- On Windows, as on Linux: `/dev` is the Sentry's dev filesystem with every registered device (fuse 10,229, and the others the Sentry registers), plus the spec's devices; `/proc`, `/sys` and `/dev` are mounted once.
- `--device /dev/fuse` works on the Windows engine; a FUSE server in a container is as supported as on the Linux engine.
- CI: podman-portable sweep `device-fuse`, `device-fuse-open` (gated on the engines) and full ci in all three modes.
- Measured (podman-portable sweep `device-engine-dev`, the engine's top-level character devices as a privileged container sees them): before, workloads 49513390508, native: `1,7 full`, `1,3 null`, `1,8 random`, `5,0 tty`, `1,9 urandom`, `1,5 zero`; after, workloads 49571703257, native, rewrite and rewrite-fxsave: the same plus `10,229 fuse`, identical to the Linux engine. `device-fuse` and `device-fuse-open` pass in all three modes.
- Isolation probes after the change (49571723788, all targets): no gaps and no problems. Their device-related rows are `ipc.devshm` (hidden) and `info.ipc.container-ns.devshm` (visible), the same on every target; the probes have no row for other device nodes.
