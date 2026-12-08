# gvisor-windows

gVisor is an application kernel for containers: it implements the Linux system-call interface in user space and runs OCI containers through its runtime, `runsc`. **This unofficial fork adds Windows as a host**, so `runsc` and the Sentry run on Windows for a standard user, without admin rights, Hyper-V, WSL or a VM. Not a Google project.

Status: an unmodified Podman 6.2.0 engine runs inside the sandbox as a standard user and passes the ten-step acceptance test in CI (`test/e2e/podman-acceptance`), on CPUs with and without FSGSBASE, under the conditions in [ADR 0002](docs/adr/0002-what-done-means.md). Releases contain only `runsc` (Windows and Linux) and a hello bundle; the ready-to-run Podman bundle (engine image, start/stop script) lives in [lhns/podman-portable](https://github.com/lhns/podman-portable).

**Not a security sandbox on Windows.** The port runs Linux code natively and catches its system calls by rewriting them; code that jumps into the middle of an instruction can still reach the Windows kernel. The processes that run Linux code do so as AppContainer (LPAC) processes derived from a lockdown token, in a job, without win32k or child processes ([ADR 0054](docs/adr/0054-appcontainer-stubs-by-default.md), [ADR 0050](docs/adr/0050-appcontainer-stubs-on-the-reserved-creation.md), [ADR 0040](docs/adr/0040-stub-processes-run-under-a-lockdown-token.md)): such code cannot open the user's files, registry, pipes, network sockets (host loopback services included) or other processes. If a host cannot start such stubs, `runsc` stops at start with a message; `WINSTUB_SANDBOX=lockdown` runs them under the lockdown token instead, which still lets them open network sockets as the user. Every NT system call stays reachable, and the engine process opens host folders with the user's own rights ([results 3m](docs/results/3m-security-boundary.md)). Treat it as a compatibility layer, not an isolation boundary. Not supported: raw `syscall` instructions in code a program writes into writable and executable memory (binary translators such as QEMU user mode or Valgrind; JITs such as the JVM and V8 are fine), see [ADR 0030](docs/adr/0030-writable-executable-memory-runs-unpatched.md). Roadmap: [docs/roadmap.md](docs/roadmap.md). Decisions: [docs/adr/](docs/adr/).

---

Upstream README of the `go` branch:

# gVisor

This branch is a synthetic branch, containing Go sources and the C sources of
runsc's sidecars, that is compatible with standard Go tools. Build runsc and
its Go sidecars with CGO_ENABLED=0, and build the C sidecars with the flags in
their BUILD files on the master commit that each go branch commit merges. See
the master branch for authoritative sources and tests.
