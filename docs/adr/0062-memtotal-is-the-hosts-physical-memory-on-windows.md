# 0062. MemTotal is the host's physical memory on Windows

- Status: Proposed (worker, 2026-12-15)
- Date: 2026-12-15

## Context
- `/proc/meminfo` and `sysinfo` on Windows showed `MemTotal: 2097152 kB` whatever the host had (podman-portable workloads 47810680525, oom `guest-meminfo`). runsc.exe never passed `TotalMem` to the Sentry, so `usage.TotalMemory` fell back to its 2 GB floor.
- runsc on Linux passes `--total-memory`: the host's `MemTotal`, or the sandbox cgroup's memory limit when lower. The engine has no memory limit on either OS.
- JVMs without `-Xmx` size their heap from it (a quarter by default), and databases and `free`/`top` read it; on a 16 GB host they planned for 2 GB.

## Decision
- runsc.exe passes the host's physical memory (`GlobalMemoryStatusEx`, `ullTotalPhys`) as `TotalMem`, as runsc does on Linux for a sandbox without a limit. If Windows does not answer, nothing is passed and the 2 GB floor stays.
- `TotalHostMem` stays unset on Windows: on Linux it also sizes tmpfs mounts without `size=` (half of it), and the engine's root overlay and its `/run`, `/tmp`, `/var/tmp` would get that limit where they have none today. That is a separate change with its own risk.

## Consequences
- `MemTotal` and `sysinfo.totalram` show the host's RAM; `MemFree`/`MemAvailable` are that minus the Sentry's usage, as on Linux runsc. A container's `--memory` limit is still its cgroup's `memory.max`, which JVMs read first.
- `TotalMem` also sets the Sentry's maximum, which only the cgroup v1 memory default reads; the engine mounts cgroup v2.
- Not done: a tmpfs `size=N%` still fails on Windows ("total system memory is unknown").
