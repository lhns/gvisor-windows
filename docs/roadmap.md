# Roadmap

Everything between the GENERATED markers is rebuilt from `roadmap/nodes.yaml`; edit that file, not the regions. Text outside the markers is kept.

## Legend

<!-- BEGIN GENERATED: legend -->
```mermaid
flowchart TB
    %% legend
    subgraph lg_g0["Done: colour is the rating"]
        direction LR
        lg_s0["✔ very successful"]
        lg_s1["✔ successful, or fixed"]
        lg_s2["✔ mixed"]
        lg_s3["✔ bad (regression)"]
        lg_s4["✔ done, not rated"]
    end
    subgraph lg_g1["Closed"]
        direction LR
        lg_s5["✖ dead end"]
        lg_s6["↷ superseded"]
    end
    subgraph lg_g2["Open: colour is the state"]
        direction LR
        lg_s7["▶ in progress"]
        lg_s8["⏳ built, waiting"]
        lg_s9["○ next"]
        lg_s10["⛔ blocked"]
        lg_s11["⏸ parked"]
        lg_s12>"⚠ open, never rated"]
    end
    subgraph lg_shape["Shape: kind"]
        direction LR
        lg_k0["○ feature"]
        lg_k1[/"○ experiment"/]
        lg_k2["○ tooling"]
        lg_k3>"⚠ defect"]
        lg_k4{{"○ owner-decision<br/>(open, not drawn)"}}
        lg_k5{{"✔ owner-decision<br/>(decided)"}}
    end
    subgraph lg_edge["Arrow (in the trees every arrow points down, forward in time)"]
        direction LR
        lg_e0a["prerequisite"]
        lg_e0b["depends on it"]
        lg_e1a["old design"]
        lg_e1b["replaced by"]
        lg_e2a["rated node"]
        lg_e2b["qualified by a later finding"]
    end
    lg_g0 ~~~ lg_g1 ~~~ lg_g2 ~~~ lg_shape ~~~ lg_edge
    lg_e0a --> lg_e0b
    lg_e1a -.-> lg_e1b
    lg_e2a -.-> lg_e2b
    linkStyle 6 stroke:#e69500,stroke-width:3px,stroke-dasharray:2 3
    classDef vsucc fill:#2e9e4f,stroke:#1b6b34,color:#fff
    classDef succ fill:#bfe8c8,stroke:#2e9e4f,color:#111
    classDef mixed fill:#ffd37a,stroke:#c98a00,color:#111
    classDef bad fill:#f28b82,stroke:#b3261e,color:#111
    classDef dead fill:#e6e6e6,stroke:#777,stroke-dasharray:5 5,color:#555
    classDef inprog fill:#a8cdf5,stroke:#1f6fc5,color:#111
    classDef next fill:#fff,stroke:#333,color:#111
    classDef blocked fill:#fff,stroke:#b3261e,stroke-dasharray:2 2,color:#111
    classDef parked fill:#f3f3f3,stroke:#999,color:#555
    classDef unrated fill:#fff,stroke:#333,stroke-dasharray:1 3,color:#111
    classDef gate fill:#d9c2f0,stroke:#7b3fb5,color:#111
    classDef decided fill:#ece0f7,stroke:#7b3fb5,stroke-dasharray:2 2,color:#111
    classDef finding fill:#ffe0b2,stroke:#d84315,stroke-width:2px,color:#111
    classDef waiting fill:#e3f2fd,stroke:#1f6fc5,stroke-dasharray:5 5,color:#111
    class lg_s0 vsucc
    class lg_s1 succ
    class lg_s2 mixed
    class lg_s3 bad
    class lg_s4 unrated
    class lg_s5,lg_s6 dead
    class lg_s7 inprog
    class lg_s8 waiting
    class lg_s9,lg_k0,lg_k1,lg_k2,lg_e0a,lg_e0b,lg_e1a,lg_e1b,lg_e2a,lg_e2b next
    class lg_s10 blocked
    class lg_s11 parked
    class lg_s12,lg_k3 finding
    class lg_k4 gate
    class lg_k5 decided
```

Owner calls are the purple shape. A decided owner call is drawn; an open one is not, and is listed under *Waiting on the owner*. The prefix on an overview box is its track. A prerequisite implied by a longer chain is not drawn; the node tables keep every edge.
<!-- END GENERATED: legend -->

## Ratings

<!-- BEGIN GENERATED: ratings -->
7 of 108 rated nodes are confirmed by the owner.

Not yet confirmed: `platform-pg-first-run-after-pull`, `research-lkl-nommu`, `research-unkernel`, `research-flinux-translation`, `research-qemu-emulation`, `workloads-podman-on-gvisor-linux`, `research-gvisor-benchmark`, `platform-elf-alignment-survey`, `fs-persistent-image-storage`, `platform-trap-cost`, `platform-4k-section-views`, `platform-tls-register`, `platform-restricted-stub`, `sentry-go-fault-recovery`, `research-whpx-this-machine`, `workloads-podman-on-windows`, `runsc-container-on-windows`, `platform-stub-controller`, `platform-page-verification`, `platform-syscall-fast-path`, `platform-own-vdso`, `platform-winstub`, `platform-busybox-on-windows`, `sentry-timers-and-clocks`, `fs-windows-directfs`, `fs-change-notifications`, `fs-linux-metadata-on-ntfs`, `fs-handles-do-not-block-users`, `net-netstack-windows-link`, `net-port-forwarding`, `runsc-measure-cli`, `runsc-sandbox-lifecycle`, `ops-windows-ci-standard-user`, `ops-syscall-tests-on-windows`, `ops-upstream-merges`, `sentry-fault-recovery`, `sentry-host-stdio-and-tty`, `fs-root-filesystem-source`, `sentry-threads-and-signals`, `research-file-protocol`, `platform-zpoline-hooks`, `platform-no-fsgsbase-fallback`, `sentry-unix-shim`, `platform-exception-stack`, `workloads-strict-bar-linux`, `platform-static-guest-from-memory`, `net-bridge-networking`, `platform-debug-event-cost`, `platform-syscall-site-survey`, `platform-faults-per-exec`, `platform-controller-wakeups`, `platform-fp-state`, `platform-retire-prototype`, `platform-fast-process-start`, `runsc-windows-boot`, `sentry-dynamic-elf-and-exec`, `fs-attribute-cache`, `runsc-windows-lifecycle-commands`, `workloads-end-to-end-speed`, `sentry-profile-small-file-path`, `platform-recycle-stubs`, `workloads-podman-without-fsgsbase`, `platform-exception-dispatch-depth`, `ops-podman-on-the-dev-vm`, `research-linux-rootless-podman`, `platform-windows-streaming-text-decode`, `ops-app-speed-table`, `ops-stage2-first-measure`, `platform-java-within-10x`, `platform-wx-window-64k`, `platform-wx-single-view`, `platform-tripwire-in-releases`, `ops-stage2-verdict`, `fs-fsync-flush-fix`, `platform-patch-cache`, `platform-idle-memory-return`, `fs-store-unwatched`, `platform-cheap-text-relocation`, `ops-stage2-final-run`, `platform-stub-lockdown-token`, `platform-stub-network-block`, `ops-integration-v070`, `sentry-keyctl-linux-errors`, `sentry-posix-acl-enodata`, `sentry-linux-owner-xattr`, `sentry-mount-setattr`, `sentry-dummy-link`, `fs-dir-fsync-cost`, `platform-dynamorio-mode`, `platform-dynamorio-single-segment`, `net-forwarder-api-probe`, `net-forwarder-api-auth`, `fs-podman-run-flush-count`, `workloads-podman-run-phases`, `platform-textcache-bound`, `fs-sqlite-wal-host-folder`, `sentry-android-parity`, `sentry-loop-ext4`, `platform-boringcrypto-patched-hash`, `platform-guest-gs-base`, `net-netstack-hardening`.
<!-- END GENERATED: ratings -->

## Overview

<!-- BEGIN GENERATED: overview -->
```mermaid
flowchart TB
    subgraph bd_0["Nov 2026"]
        research_gvisor_base[/"research · ✔ Pick<br/>gVisor as the base"/]
        ops_name_and_fork{{"ops · ✔ Name it<br/>gvisor-windows"}}
        fs_compat_layer_not_boundary{{"fs · ✔ Compatibility<br/>layer, not security<br/>boundary"}}
        workloads_podman_on_gvisor_linux[/"workloads · ✔ Podman<br/>on gVisor on Linux"/]
        platform_tls_register[/"platform · ✔ Set the<br/>TLS register"/]
        ops_phase0_go_no_go{{"ops · ✔ Go or no-go<br/>after Phase 0"}}
        fs_windows_directfs["fs · ✔ Open Windows<br/>files directly"]
        net_netstack_windows_link["net · ✔ Netstack to<br/>Windows sockets"]
        net_bridge_networking["net · ✔ Bridge<br/>networking inside<br/>gVisor"]
        platform_veh_on_guest_stack_unsafe>"platform · ✔<br/>Exceptions overwrite<br/>guest stacks"]
        platform_winstub["platform · ✔ Windows<br/>platform for the<br/>Sentry"]
        platform_static_guest_from_memory["platform · ✔ Run a<br/>static guest from<br/>memory"]
        platform_fast_process_start["platform · ✔ Start<br/>guest processes fast"]
        runsc_container_on_windows["runsc · ✔ Run a<br/>container with runsc"]
        platform_busybox_on_windows["platform · ✔ Run<br/>busybox under the<br/>Sentry"]
        sentry_profile_small_file_path[/"sentry · ✔ Profile the<br/>slow file and exec<br/>path"/]
        platform_recycle_stubs["platform · ✔ Reuse<br/>stub processes across<br/>exec"]
        workloads_podman_on_windows[/"workloads · ✔ Podman<br/>passes on Windows"/]
        workloads_podman_without_fsgsbase["workloads · ✔ Podman<br/>on CPUs without<br/>FSGSBASE"]
        research_linux_rootless_podman[/"research · ✔ Podman on<br/>Linux without root"/]
        workloads_portable_bundle["workloads · ✔ One<br/>download with Podman<br/>inside"]
    end
    subgraph bd_1["Dec 2026"]
        ops_stage2_verdict[/"ops · ✔ Speed verdict<br/>in CI"/]
    end
    research_gvisor_base ~~~ workloads_podman_on_gvisor_linux
    ops_name_and_fork ~~~ platform_tls_register
    fs_compat_layer_not_boundary ~~~ platform_tls_register
    workloads_podman_on_gvisor_linux ~~~ ops_phase0_go_no_go
    platform_tls_register ~~~ fs_windows_directfs
    platform_tls_register ~~~ net_netstack_windows_link
    ops_phase0_go_no_go ~~~ net_bridge_networking
    fs_windows_directfs ~~~ platform_veh_on_guest_stack_unsafe
    net_netstack_windows_link ~~~ platform_winstub
    net_bridge_networking ~~~ platform_static_guest_from_memory
    platform_veh_on_guest_stack_unsafe ~~~ platform_static_guest_from_memory
    platform_winstub ~~~ platform_static_guest_from_memory
    platform_static_guest_from_memory ~~~ platform_fast_process_start
    platform_static_guest_from_memory ~~~ runsc_container_on_windows
    platform_static_guest_from_memory ~~~ platform_busybox_on_windows
    platform_fast_process_start ~~~ sentry_profile_small_file_path
    runsc_container_on_windows ~~~ platform_recycle_stubs
    platform_busybox_on_windows ~~~ workloads_podman_on_windows
    sentry_profile_small_file_path ~~~ workloads_podman_without_fsgsbase
    platform_recycle_stubs ~~~ research_linux_rootless_podman
    workloads_podman_on_windows ~~~ workloads_portable_bundle
    workloads_podman_without_fsgsbase ~~~ ops_stage2_verdict
    research_linux_rootless_podman ~~~ ops_stage2_verdict
    workloads_portable_bundle ~~~ ops_stage2_verdict
    research_gvisor_base --> platform_tls_register
    platform_tls_register -.-> platform_veh_on_guest_stack_unsafe
    platform_tls_register --> ops_phase0_go_no_go
    fs_compat_layer_not_boundary --> fs_windows_directfs
    platform_static_guest_from_memory --> platform_fast_process_start
    fs_windows_directfs --> runsc_container_on_windows
    runsc_container_on_windows --> workloads_podman_on_windows
    net_bridge_networking --> workloads_podman_on_windows
    workloads_podman_on_windows --> workloads_podman_without_fsgsbase
    linkStyle 25 stroke:#e69500,stroke-width:3px,stroke-dasharray:2 3
    classDef vsucc fill:#2e9e4f,stroke:#1b6b34,color:#fff
    classDef succ fill:#bfe8c8,stroke:#2e9e4f,color:#111
    classDef mixed fill:#ffd37a,stroke:#c98a00,color:#111
    classDef bad fill:#f28b82,stroke:#b3261e,color:#111
    classDef dead fill:#e6e6e6,stroke:#777,stroke-dasharray:5 5,color:#555
    classDef inprog fill:#a8cdf5,stroke:#1f6fc5,color:#111
    classDef next fill:#fff,stroke:#333,color:#111
    classDef blocked fill:#fff,stroke:#b3261e,stroke-dasharray:2 2,color:#111
    classDef parked fill:#f3f3f3,stroke:#999,color:#555
    classDef unrated fill:#fff,stroke:#333,stroke-dasharray:1 3,color:#111
    classDef gate fill:#d9c2f0,stroke:#7b3fb5,color:#111
    classDef decided fill:#ece0f7,stroke:#7b3fb5,stroke-dasharray:2 2,color:#111
    classDef finding fill:#ffe0b2,stroke:#d84315,stroke-width:2px,color:#111
    classDef waiting fill:#e3f2fd,stroke:#1f6fc5,stroke-dasharray:5 5,color:#111
    class research_gvisor_base,workloads_portable_bundle unrated
    class ops_name_and_fork,fs_compat_layer_not_boundary,ops_phase0_go_no_go decided
    class workloads_podman_on_gvisor_linux,platform_tls_register,sentry_profile_small_file_path,ops_stage2_verdict mixed
    class workloads_podman_on_windows,runsc_container_on_windows,platform_winstub,platform_busybox_on_windows,fs_windows_directfs,net_netstack_windows_link,platform_static_guest_from_memory,net_bridge_networking,platform_veh_on_guest_stack_unsafe,workloads_podman_without_fsgsbase,research_linux_rootless_podman succ
    class platform_fast_process_start,platform_recycle_stubs vsucc
```
<!-- END GENERATED: overview -->

## In plain words

<!-- BEGIN GENERATED: plain-words -->
| title | status | in plain words |
|---|---|---|
| Run a container with runsc | ✔ done · successful | The main goal: gVisor's runtime runs an OCI container on Windows for a standard user, with no admin, VM, WSL or Hyper-V. |
| Set the TLS register | ✔ done · mixed ⚠ | Check whether a normal Windows program can set the register Linux programs use for thread-local data; without it native execution fails. |
| Handle 64 KB mapping conflicts | ⏸ parked | When Linux puts two file pieces inside one 64 KB Windows window, the Sentry copies them into one fresh range instead. |
| Windows platform for the Sentry | ✔ done · successful | gVisor's platform interface implemented for Windows: address spaces, context switches and syscall delivery through stub processes. |
| Run busybox under the Sentry | ✔ done · successful | First end-to-end milestone: gVisor's kernel runs an unmodified busybox shell on Windows. |
| Use hardware acceleration when available | ⏸ parked | Where the Windows Hypervisor Platform is enabled, a second platform could run guests in a hardware VM, chosen automatically like runsc's autoplatform. |
| Run a static guest from memory | ✔ done · successful | Thinnest end-to-end slice: the Sentry on Windows runs one embedded static program from its own memory filesystem, without host files, network or threads. |
| Exceptions overwrite guest stacks | ✔ fixed | Windows writes about 3 KB of exception data below the faulting thread stack pointer, so in-process handlers can corrupt Linux code; faults must go to the Sentry as debugger instead. |
| Binary translation as a fallback | ⏸ parked | Translate guest code (as the owner's v3compat does with DynamoRIO on Linux) only if debugger faults or unpatchable syscalls prove too slow, or to support CPUs without FSGSBASE. |
| Start guest processes fast | ✔ done · very-successful | A guest process takes 280-560 ms to start through the Sentry, against 18 ms for a bare stub; profile the gap and keep a pool of ready stubs. |
| Reuse stub processes across exec | ✔ done · very-successful | Each fork+exec starts two stub processes at about 10 ms each; recycling a stub on release and execve and mapping memory up front would cut process start further. |
| Engine start patch state on disk | ⏸ parked | The engine's own large Go programs could keep their patch results on disk between starts, saving about 1.2 to 1.5 s of an engine start of about 4 s in rewrite-fxsave. |
| A real security boundary on Windows | ▶ in progress | Make the Windows port contain a malicious container as far as Windows allows: restricted tokens or AppContainer and a job object for the stub processes, process mitigations, and an engine limited to the store and the shared folder. |
| Confine the engine process | ○ next | The engine process (the Sentry) itself runs with fewer rights than the user, limited to the store and the shared folder, so a guest that escapes into it cannot reach the rest of the user's files. |
| Optional hypervisor mode | ⏸ parked | A platform that runs container code in a hardware-virtualized address space through Windows' hypervisor API, the only full security boundary on Windows. |
| Fused relocate and apply | ⏸ parked | Relocating a cached patch and applying it in one pass would save about half of the remaining 1.2 ms per large re-placed text in the rewrite modes. |
| Optional kernel driver mode | ⏸ parked | An optional mode with a signed Windows kernel driver that intercepts the stubs' system calls before they reach the NT kernel, so nothing needs patching; for machines where an administrator installs it. |
| Syscalls through a pico provider | ⏸ parked | Running stubs as pico processes (as WSL1 does) would hand every system call to a provider driver instead of the NT kernel. |
| Java step hung once under lockdown | ⏸ parked | In one speed run a java step hung for 142 minutes under the stub lockdown; twelve later legs with hang dumps did not hang, so it is recorded to be caught with a dump if it recurs. |
| Measure stub recycling cost | ○ next | We measure what a fresh stub per process costs against recycling stubs, using the fork-and-exec test (dyn-forkexec). |
| Recycle stubs only within a container | ⛔ blocked | A stub is reused only for processes of the same container, so one container cannot leave threads or patches in a stub that another container then gets. |
| UPX's block headers mark its compressed bytes as data | ⏸ parked | A UPX stub page with more than four unreached syscall look-alikes keeps them all guarded, because the compressed ranges named by UPX's own headers are known to be data. |
| Guests see patches in their code | ⚠ open | ClickHouse's server exits at start on Windows: it hashes its own code in memory, finds the engine's syscall patches there and stops (code 246). |
| Re-placing large patched pieces is slow | ⚠ open | Moving a cached patch of a large code piece to a program's new load address takes about 20 ms, and a ClickHouse start does it about 800 times. |
| Rare exec that never returns | ⚠ open | Once in 38 Windows acceptance runs of v0.9.0's build (none in 35 of v0.8.0), one podman exec printed its output but never returned to the client; the engine stayed healthy. Cause unknown. |
| Merge gate pgbench read-only check in rewrite mode varies | ⚠ open | The merge speed gate's pgbench -S check in rewrite mode failed once (1.148x against a 1.10x bound) on a change that is a no-op for the gated workload, and passed at 1.085x and 1.006x on the same code; the check or the mode is noisier than its bound. |
| Engine died once in keyring test | ⚠ open | The Linux engine disappeared once (its socket vanished) during podman-portable's limits-linux keyring-no-quota step on a windows head after v0.11.0; it did not reproduce, and no engine logs were kept. |
| %gs sites in executable memory the Sentry did not analyse | ⚠ open | The engine rewrites %gs instructions only where it knows which bytes are code; a file mapping made executable later with mprotect, or a file the ELF analysis gives up on, is scanned whole, so data bytes there can be taken for %gs code and changed. |
| Left %gs site log lines name no view | ⚠ open | When the engine leaves a %gs instruction unrewritten it logs where, but the line always says "no view", so the log cannot tell which mapping the site is in. |
| ART's CC collector on the Windows engine | ⏸ parked | Old or custom Android images that run ART's CC collector need a 1 GiB heap at 0x6000000 in the low 4 GiB; on Windows the engine loads executables at 0x10000000-0x20000000, inside that range, so CC cannot start there. |
| Why debugger polls help busy hosts | ⚠ open | 100 ms debugger polls of the stubs in a CPU job turn a 12 to 25 s container start under busy jobs into about 1.5 s, and no other change we tried (more Go Ps, timer wakeups, debugger or engine priority) matched them; the mechanism is unknown. |
| Native %fs repairs under preemption | ⚠ open | In native mode the Sentry repairs a busy thread's lost %fs base after each preemption, and next to a busy container that takes about one CPU, so B's start stays at 1.8 to 1.9x idle against 1.2 to 1.5x in rewrite. |
| %gs sites trap at piece starts | ⚠ open | %gs sites in the first 48 bytes of a mapped text piece without context below are not trusted (the piece may begin inside an instruction) and always go to the debugger, even where the file says exactly where code starts (the start of an oat file's text). |
| %gs rewrite patches data bytes | ⚠ open | Since ADR 0086 every %gs site is either rewritten or patched to trap, never left alone; byte patterns in data that only look like %gs instructions (text such as 'ec', 'en', 'e.c') are therefore overwritten with ud2 in rewrite mode, silently corrupting the data. |
| %fs scan swallows real %fs instructions | ⚠ open | The engine's linear code scan can decode bytes out of step so that one instruction swallows the 0x64 prefix of a real %fs instruction after it; that %fs site is then not rewritten and runs through the debugger on every execution, which is slow but not wrong. |
| Two new CI flakes | ⚠ open | Two cases failed once in ci without a code cause: the sentry-guests case gospin_go ('too few collections: 2', a GC count in a timed window) and the windows-android case ebpf_sockfilter_accept, which timed out natively (120 s) waiting for retransmitted data after detach. |
| FS repair retries a jump to 0 | ⚠ open | When a guest jumps to address 0, the Windows engine first retries the fault 100,000 times as a possible lost %fs base before delivering SIGSEGV: about 15 s of Sentry CPU per crash. |
| Event waiting on IOCP | ⏸ parked | Waiting for many host events at once (epoll on Linux) moves to Windows completion ports. |
| Profile the slow file and exec path | ✔ done · mixed | Creating a file on tmpfs costs about 1 ms and a fork+exec 32 ms on Windows; find where the time goes (syscall round trips, page faults, debug events, Sentry work) and fix the top causes. |
| One-off negative WaitGroup panic | ⏸ parked | A "negative WaitGroup counter" panic seen once in safecopy tests is not explained by stack overrun and did not recur in 1600 runs. |
| Foreign-architecture containers | ○ next | podman run --platform linux/arm64 fails with "Exec format error" on both engines, because the Sentry has no binfmt_misc to hand foreign binaries to qemu. |
| Audit shared pages as hostile input | ○ next | We check every place the Sentry reads the thread pages and control area that a guest can overwrite, and treat their contents as untrusted. |
| Android binder in the Sentry | ▶ in progress | Implement Android's binder IPC (binderfs, /dev/binder) in the Sentry so Android system containers such as redroid can run; upstream gVisor dropped its only binder code, a BINDER_VERSION stub, in 2019. |
| Real eBPF in the Sentry | ▶ in progress | An eBPF verifier, interpreter, maps, bpffs with pins and the cgroup, socket, tc and tracepoint hooks Android attaches programs to, so per-app traffic accounting, data saver and the per-app firewall work. |
| Real eBPF traffic-control attach | ⛔ blocked | Attach Android's tc (SCHED_CLS/SCHED_ACT) programs to a clsact qdisc in the Sentry's netstack, so clat (IPv4 over IPv6-only networks) and tethering offload work; ADR 0079 loads them without attaching. |
| userfaultfd and MREMAP_DONTUNMAP in the Sentry | ○ next | userfaultfd (SIGBUS mode, MISSING registration, COPY/ZEROPAGE/WAKE) and mremap MREMAP_DONTUNMAP, so Android's ART runs its CMC garbage collector with its boot image instead of falling back to CC and running imageless. |
| Policy routing in netstack | ○ next | Multiple routing tables and FIB rules (priority, fwmark/mask, iif/oif, uid range; to-table, unreachable, prohibit actions) in netstack, as Linux 6.6 fib_rules, so Android's netd can set up its networks and an Android app gets a connected network. |
| dma-buf heaps in the Sentry | ○ next | /dev/dma_heap/system (DMA_HEAP_IOCTL_ALLOC, memory-file-backed dma-buf fds) so Android's media codecs and scrcpy's screen encoder work. |
| Checkpoint of new Sentry state untested | ⚠ open | Checkpoint and restore of the state added for Android (policy routing rules and tables in every netstack, the userfaultfd refusal, netlink socket fields, mm fields) has never run in CI, and several *_state_autogen.go files were edited by hand or are stale instead of generated by go_stateify. |
| Android boots about 2x slower | ⚠ open | redroid 15 under runsc reaches boot_completed in about 25 s from init vs 10.7 s natively, and app start takes 670-940 ms vs 263 ms, even with ART's CMC collector and boot image; the biggest single part is first-boot dexopt, where dex2oat runs about 3x slower. |
| Android on the Windows engine | ▶ in progress | redroid 15 boots and starts an app under runsc.exe in the native, rewrite and rewrite-fxsave modes (ADR 0077 milestone 6); the Android test cases already pass there. |
| Exit skips file flush | ⚠ open | When a process exits or execs, Linux closes each of its fds with filp_close, which calls the file's flush; the Sentry's fd-table teardown (FDTable.RemoveIf, used at exit and for close-on-exec) only drops the reference, so the file's OnClose never runs there: FUSE servers see no FLUSH, gofer files are not flushed to the host and mq_notify registrations stay, in every container. |
| Probe samples network too early | ⚠ open | The android probe reads Android's network state once, right after boot_completed; the default network can arrive seconds later, so net and verify checks fail by timing, not by a gap. Poll until a default network exists (bounded) before sampling. |
| Nested Android counts no traffic | ⚠ open | With redroid nested in podman-portable's engine, netd's per-uid traffic counters (stats_map) stay 0 0 while fetches succeed; under bare runsc they count bytes. |
| Memory manager tests never run | ⚠ open | The unit tests of the Sentry's memory manager package are in no CI job; listed in linux-parity's go-test they fail before testing anything, so regressions in them go unseen. |
| Android system server reads address 0 | ⚠ open | On the Windows engine system_server's display thread reads address 0 from boot-framework.oat code three times during boot; the boot completes anyway, so it is probably an ART implicit null check, but it is not confirmed. |
| Android on Windows uses much memory | ⚠ open | A booted Android container on the Windows engine commits 12.3 GB and the engine's processes hold 3.8 GB private and 9.8 GB working set, far above what the same boot needs on Linux; a cost to cut once Android runs. |
| Compatibility layer, not security boundary | ✔ done · n/a | The sandbox may open the user's files directly with the user's rights; it isolates containers from each other, not from the user. |
| Open Windows files directly | ✔ done · successful | The Sentry opens NTFS files itself for bind mounts, with its own caches, instead of going through a file protocol. |
| Release parked handles on request | ⏸ parked | A later idea. A parked host handle would hold an oplock, so Windows asks for it back when another program wants to replace or exclusively open the file, and the engine closes it then, instead of keeping it about a second. |
| Netstack to Windows sockets | ✔ done · successful | gVisor's own TCP/IP stack sends guest traffic out through ordinary Windows sockets, like a user-space NAT. |
| Bridge networking inside gVisor | ✔ done · successful | Podman's default network creates a bridge and veth pairs over netlink; gVisor lacks part of that, so it fails today. Fix it in gVisor itself, first on Linux, then it carries over to Windows. |
| Publish ports beyond loopback? | ○ next | The owner decides whether published ports may use UDP and listen on a host address other than 127.0.0.1, which exposes them to the LAN and can trigger Windows Firewall prompts. |
| Publish UDP ports | ⛔ blocked | podman run -p 53:53/udp works: the port is forwarded to the container. |
| Honour the host address of -p | ⛔ blocked | podman run -p 192.168.1.5:8080:80 listens on that address when the owner allowed it, and a ::1 listener exists. |
| Warn about an ignored -p address | ○ next | When -p names a host address other than 127.0.0.1, the engine prints one line saying the port is published on 127.0.0.1 only. |
| Let containers reach host localhost? | ○ next | The owner decides whether containers may reach services on the host's localhost, as host.containers.internal does on Linux, for an allowlist of ports. |
| nftables tests don't compile | ⚠ open | The Go tests of pkg/tcpip/nftables don't compile on the windows branch (tcpip.Address.Len and AddressWithPrefix.Address undefined, left over from the upstream netip change), and the package is not in test/parity/gotest.txt, so none of its tests run. |
| Fuzz the netstack rule paths | ○ next | Fuzz targets for the iptables rule blob, nftables batches with evaluation, and route/rule netlink, to find guest-reachable crashes that reading the code cannot see. |
| Guest UDP flows are unbounded on Windows | ⚠ open | On the Windows engine, every new guest UDP flow gets its own goroutines and host socket with no limit, so one container can use up host resources (TCP is capped at 1024). |
| nftables nested attribute checks never run | ⚠ open | The netstack's nftables parser never runs the checks attached to nested attributes (set descriptions, element lists, element expressions), so malformed nested input reaches the code that uses it instead of failing at parse time as on Linux. |
| Per-interface net sysctls do nothing | ⚠ open | Writes to /proc/sys/net/ipv4/conf/<interface>/* (such as netavark's conf/podman0/route_localnet=1) are kept per procfs mount but never reach the network stack, so per-interface settings have no effect. |
| Podman on gVisor on Linux | ✔ done · mixed ⚠ | Run the acceptance test on stock gVisor on Linux; whatever fails there is a gap in gVisor itself, not in the port. |
| Podman passes on Windows | ✔ done · successful | The bar for enough features: an unmodified Podman engine passes the acceptance test on gVisor on Windows. |
| Podman on CPUs without FSGSBASE | ✔ done · successful | The same acceptance in rewrite mode, which older CPUs and this development VM need because they cannot set the %fs base from user mode. |
| One download with Podman inside | ✔ done · unrated | lhns/podman-portable ships one binary per OS with runsc, the Podman engine image, the Podman client and a docker name for it; v0.5.0 (on runsc v0.3.0) for Windows and Linux. |
| Compose output cut before the end | ⏸ parked | Sometimes 'docker compose up --abort-on-container-exit' shows only the first line of a container's output although the container wrote all of it and exited 0, so the acceptance's compose step fails on a missing line. |
| Appstart ClickHouse and health rows fail | ⚠ open | In the appstart profile, ClickHouse never answers and the in-engine healthcheck probe fails on Windows. Both are the test harness, not the engine. |
| Pick gVisor as the base | ✔ done · unrated | Of all ways to run Linux code on Windows without admin, gVisor's user-space Linux kernel is the only one that already runs containers. |
| Podman on Linux without root | ✔ done · successful | This branch's runsc runs an unmodified Podman engine as an ordinary Linux user without Docker or root; all 10 strict steps pass through the user-space NAT. |
| Name it gvisor-windows | ✔ done · n/a | The project is an unofficial fork of gVisor's Go branch called gvisor-windows. |
| Go or no-go after Phase 0 | ✔ done · n/a | Go: the owner asked for the full project; ADR 0004 lists the conditions. |
| Try it on a real work machine | ○ next | All evidence comes from GitHub hosted Windows images; the owner runs runsc.exe once on a work machine to check FSGSBASE and whether security software tolerates the generated stub being debugged. |
| Speed verdict in CI | ✔ done · mixed | In CI, postgres throughput, a durable write, Java and the steady postgres start are all within the speed limits in every mode; only the first postgres starts right after pulling images miss in the rewrite modes, because the disk is still writing the pulled images. |
| Finish the December cleanup | ○ next | The review points of the 2026-12-08 cleanup that were not fixed yet. |
<!-- END GENERATED: plain-words -->

## Ready now

<!-- BEGIN GENERATED: ready-now -->
**linux-ci**

- `sentry-checkpoint-android-state`: Checkpoint of new Sentry state untested
- `sentry-android-boot-gap`: Android boots about 2x slower
- `platform-engine-death-keyring`: Engine died once in keyring test
- `net-nftables-tests-build`: nftables tests don't compile
- `net-netstack-fuzz`: Fuzz the netstack rule paths
- `sentry-android-probe-net-sample`: Probe samples network too early
- `sentry-android-nested-statsmap`: Nested Android counts no traffic
- `sentry-mm-tests-not-in-ci`: Memory manager tests never run
- `net-nft-nested-validators`: nftables nested attribute checks never run
- `net-sysctl-ifname-stubs`: Per-interface net sysctls do nothing

**windows-ci**

- `sentry-foreign-arch-containers`: Foreign-architecture containers
- `platform-sentry-confinement`: Confine the engine process
- `net-publish-host-ip-warning`: Warn about an ignored -p address
- `platform-stub-recycle-cost`: Measure stub recycling cost
- `sentry-shared-pages-hostile-audit`: Audit shared pages as hostile input
- `ops-cleanup-2026-12-followup`: Finish the December cleanup
- `platform-guest-reads-patched-code`: Guests see patches in their code
- `platform-large-relocation-cost`: Re-placing large patched pieces is slow
- `platform-exec-never-returns-rare`: Rare exec that never returns
- `sentry-userfaultfd`: userfaultfd and MREMAP_DONTUNMAP in the Sentry
- `sentry-policy-routing`: Policy routing in netstack
- `sentry-dma-heap`: dma-buf heaps in the Sentry
- `platform-gate-pgbench-rewrite-variance`: Merge gate pgbench read-only check in rewrite mode varies
- `sentry-fdtable-exit-flush`: Exit skips file flush
- `platform-gs-unanalysed-exec`: %gs sites in executable memory the Sentry did not analyse
- `platform-gs-left-log-view`: Left %gs site log lines name no view
- `platform-debug-poll-effect`: Why debugger polls help busy hosts
- `platform-native-fs-repair-under-preemption`: Native %fs repairs under preemption
- `net-winnat-udp-flows`: Guest UDP flows are unbounded on Windows
- `sentry-android-display-lowfault`: Android system server reads address 0
- `sentry-android-windows-footprint`: Android on Windows uses much memory
- `platform-gs-piece-start-zone`: %gs sites trap at piece starts
- `platform-gs-data-patched`: %gs rewrite patches data bytes
- `platform-fs-prefix-swallow`: %fs scan swallows real %fs instructions
- `platform-ci-new-flakes-1231`: Two new CI flakes
- `platform-fs-repair-exec-zero`: FS repair retries a jump to 0
- `workloads-appstart-clickhouse-health-windows`: Appstart ClickHouse and health rows fail
<!-- END GENERATED: ready-now -->

## Running

<!-- BEGIN GENERATED: running -->
**windows-ci**

- `platform-windows-security-boundary`: A real security boundary on Windows
- `sentry-binder`: Android binder in the Sentry
- `sentry-ebpf`: Real eBPF in the Sentry
- `sentry-android-windows-engine`: Android on the Windows engine
<!-- END GENERATED: running -->

## Built, waiting

<!-- BEGIN GENERATED: built-waiting -->
_None._
<!-- END GENERATED: built-waiting -->

## Waiting on the owner

<!-- BEGIN GENERATED: waiting-on-owner -->
- `ops-run-on-a-work-machine`: Try it on a real work machine
- `net-publish-lan-decision`: Publish ports beyond loopback?
- `net-host-loopback-decision`: Let containers reach host localhost?
<!-- END GENERATED: waiting-on-owner -->

## Timeline

<!-- BEGIN GENERATED: timeline -->
[The timeline](roadmap/timeline.md) shows every dated node as a bar from its start to its end.

Generated on 2027-01-02.
<!-- END GENERATED: timeline -->

## Done, by month

<!-- BEGIN GENERATED: done-by-month -->
<details><summary><b>Jan 2027</b>: 7 done</summary>

- `net-netstack-hardening`: Guest-reachable netstack panics become drops (✔ done · successful). Every netstack panic a container can reach with packets or the rules it installs becomes a dropped packet or a refused call, counted and logged, as Linux does; a container can no longer end the engine (ADR 0087).
- `net-published-port-dnat`: Containers' net sysctls reach the engine (✔ fixed). /proc/sys/net acted on the engine's network namespace whichever container wrote it, so Android's netd, writing ip_forward=0 at start, turned off forwarding in the engine and ports published by netavark (nftables DNAT) got no data, from the host and from the engine's own loopback. Any privileged container could do the same; the Android flags only let Android boot. Each container's net sysctls now act on its own namespace, as on Linux.
- `platform-busy-guest-engine-share`: Busy guests slow the engine (✔ fixed). Go turns off Windows' priority boost for runsc while the stubs keep it, so busy guest threads outrank the Sentry's woken threads; guest threads out for more than 100 ms are now lowered two levels, and a container starts in 0.6 to 0.8 s next to a busy one instead of 19 to 79 s.
- `platform-gs-prefix-misparse`: %gs scan misparses prefixes across instructions (✔ fixed). The engine's code scan sometimes reads the last bytes of one instruction as prefixes of the next, so a real %gs load in libart (the thread's self pointer) is not rewritten and ud2 lands over the previous instruction.
- `sentry-android-ams-restart-flake`: Android system_server restart flake (no new ams_ready) (✔ fixed). After podman-portable's restart check kills system_server inside redroid, Android sometimes never reports a new activity manager ready, so the restart test fails.
- `platform-gs-zero-pad-swallow`: Zero padding hides a %gs load (✔ fixed). Hand-written code pads its entry points with zero bytes; when the count is odd, the engine's code scan reads the last zero and the 0x65 of the next instruction as one add, so a real %gs load (ART's Thread self pointer in the interpreter) is not rewritten, reads the Windows thread block instead and crashes zygote.
- `platform-veneer-size-class`: Text-cache veneers grew a size class (✔ fixed). The %gs fields added to each text-cache veneer pushed it from 128 to 152 bytes, into Go's 160-byte size class, so the engine held about 12 MB more at idle; repacking the fields brings it back.

</details>

<details><summary><b>Dec 2026</b>: 111 done, 2 abandoned</summary>

- `fs-fsync-flush-fix`: Faster durable writes on host folders (✔ done · successful). A container fdatasync uses the Windows data-only flush, and the engine stops forcing a metadata change into every flush by setting the write time on each write.
- `fs-host-handle-cache`: Reuse host file handles (✔ done · unrated). Writes, syncs and reads of a host-folder file reuse a parked Windows handle from the file's second use on, instead of opening and closing the file each time; idle handles close after about a second, and on delete or rename.
- `fs-store-unwatched`: Unwatched engine store (✖ dead end). The engine's own image and volume store is mounted without watching for changes made from Windows, so writes there skip the write-time set and the change stream; shared folders keep watching.
- `ops-perf-levers-go`: Build the speed levers (✔ done · n/a). The owner decided to build the flush fix and the write-handle cache together, and then the further speed levers: patch results kept across starts, returning idle memory, and an unwatched engine store.
- `ops-stage2-check`: A speed check that fails (✔ done · unrated). A step of the dispatch-only app speed job compares every Windows mode with the speed limits, prints pass or fail per row with the CPU-loop ratio beside it, and fails the job on any miss.
  - Interleaved in-place flush in appspeed, shared with pgstart (2026-12-01)
  - Steady postgres start row in appspeed (2026-12-01)
  - Idle and ProfFirst options of the pgstart rounds (2026-12-01)
- `ops-stage2-pg-gate-corrected`: Postgres start judged CPU-corrected (✔ done · n/a). The owner decided that postgres time-to-ready is checked twice, right after an image pull and in steady state, and that both pass on the factor over Linux gVisor divided by the CPU speed ratio (at most 3x); every other limit stays on the raw factor.
- `ops-stage2-verdict`: Speed verdict in CI (✔ done · mixed). In CI, postgres throughput, a durable write, Java and the steady postgres start are all within the speed limits in every mode; only the first postgres starts right after pulling images miss in the rewrite modes, because the disk is still writing the pulled images.
- `ops-stage2-vm-fsync`: Durable write on the dev VM (✔ done · unrated). On the dev VM, one fsync in a container cost 2.26x (fdatasync) and 2.12x (fsync) a plain Windows flush on the same disk, just above the 2x limit; in CI it is 1.0x to 1.5x.
- `platform-engine-hang-after-idle`: Engine stopped answering after idle (✔ fixed). The hang after the idle wait was runsc memdump, not the engine: the control pipe of runsc run had no buffer, so a request of exactly 65 bytes left both sides waiting for each other; the pipe now has buffers.
- `platform-idle-memory-return`: Return memory when idle (✔ done · successful). When the engine has stopped working for about ten seconds, it gives the Go memory it no longer uses back to Windows instead of keeping it for minutes.
- `platform-patch-cache`: Keep patch results across starts (✖ dead end). Keeping more patched program text, in memory or on disk, does not make a postgres start faster in the rewrite modes, because moving a kept patch to where the program lands costs as much as patching it again.
- `platform-pg-first-run-after-pull`: Slow first runs after a pull (✔ done · successful). The first one or two postgres starts after an image pull are slow because the disk is still writing the pulled image: about 300 MB of cached writes drain for 16 to 24 s, and initdb's 1060 file syncs wait behind them.
- `fs-dangling-symlink-owner`: Owner of a dangling symlink (✔ fixed). Changing the owner of a symlink on a Windows folder (chown -h) went through the link: for a link whose target does not exist it failed, so images with such links did not unpack, and on a share the error was hidden. The owner is now stored on the link itself.
- `fs-handles-on-shares-decision`: Parked handles on shared folders (✔ done · n/a). The owner decides whether parked host handles stay on folders shared with Windows, where a Windows safe save of a file a container reads every 0.5 s is refused, or only on the engine's own store.
- `fs-park-handles-per-mount`: Parked handles per mount (✔ done · unrated). A host-folder mount option park-handles=on\|off decides whether file handles are kept open after use; podman-portable turns it off on the shared folder by default, so Windows editors can replace files a container reads.
- `ops-owner-fix-isolation`: Fix every isolation gap (✔ done · n/a). The owner decided that every gap found in container isolation, resource limits and the Windows security boundary gets fixed, not only reported.
- `ops-pg-after-pull-reported`: First postgres start after a pull reported (✔ done · n/a). The owner decided that the first postgres start right after an image pull is printed with its cause but no longer fails the speed check; the steady postgres start stays limited to 3x gVisor on Linux in every mode.
- `platform-cheap-text-relocation`: Cheaper re-placing of patched code (✔ done · mixed). The patched-code cache now keeps only what each patch changed, so moving a kept patch to where a program lands is about three times cheaper in the rewrite modes and a postgres start spends less than two thirds of the time it did on patching.
- `platform-fs-indirect-branch`: Calls through %fs memory run unrewritten (✔ fixed). In the rewrite modes, call and jmp through a pointer in thread-local storage (call *%fs:x, 158 sites in opencode) were neither rewritten nor sent to the debugger, so they jumped to a wrong address and crashed.
- `platform-fsrealwindows-flaky`: Real-DLL patch test fails sometimes (✔ fixed). TestFSRealWindows failed twice in the rewrite leg, on different branches, in three cases that store through %fs into the stub's own memory below the guest range, and passed on rerun both times.
- `runsc-forward-to-unix-socket`: Forward the API to a socket (✔ done · unrated). runsc's pipe and socket forwarders can target a Unix socket inside the sandbox instead of a TCP port, so the Podman engine serves its API only on a socket, as on Linux, and no container can reach it.
- `runsc-stdin-eof-compose`: Piped input never ends compose run (✔ fixed). Input piped into docker compose run (and docker run -i over the named pipe) never reached its end in the container, because the named pipe could not carry a half-close. The pipe is now a message pipe, as Docker's own is, and the end of input arrives.
- `sentry-dummy-link`: Dummy network interfaces (✔ done · successful). A dummy link discards what is sent to it and never receives, with a random MAC and MTU 1500, as Linux's dummy driver.
- `sentry-keyctl-linux-errors`: keyctl returns Linux's results (✔ done · successful). keyctl now gives the errors Linux gives for every special key ID, supports reading a keyring and the user and user session keyrings, and answers unknown operations with EOPNOTSUPP.
- `sentry-linux-owner-xattr`: Rootless Linux keeps owners in xattr (✔ done · successful). With runsc --rootless the owner of a file or directory the host cannot hold (chown to another id, files a non-root user creates) is kept in the host xattr user.gvisor.owner, which the application can never see or set.
- `sentry-mount-setattr`: mount_setattr(2) sets mount attributes (✔ done · successful). mount_setattr changes read-only, nosuid, nodev, noexec and atime on a path or a detached mount, recursively with AT_RECURSIVE, and sets propagation. Attributes the Sentry cannot honour (id-mapped mounts) give EINVAL, so crun falls back to mount(2); podman run --uidmap now works.
- `sentry-posix-acl-enodata`: POSIX ACL reads give ENODATA (✔ done · successful). getxattr and removexattr of system.posix_acl_access or system.posix_acl_default on gofer mounts (volumes, the share, the store) give ENODATA, as Linux does for a file without an ACL, instead of EOPNOTSUPP; setting an ACL stays refused.
- `fs-engine-space-reserve`: Keep room for the engine on a full disk (✔ done · n/a). When a container fills the volume of the share and the store, Podman cannot record exit codes and podman info fails until space is freed, on Linux as on Windows; the owner decides whether the share should stop short of the last bytes (a reserve, as ext4 keeps for root) so the engine keeps answering.
- `fs-engine-space-reserve-build`: Reserve room for the engine on a full disk (✔ done · unrated). Containers get ENOSPC with 256 MiB of the volume still free (mount option reserve=, only writers with CAP_SYS_RESOURCE such as Podman itself may use it), so Podman still records exit codes and info, ps, create and run keep answering on a full disk, as rootful Podman does on an ext4 volume with reserved blocks.
- `fs-full-disk-api-error`: Engine API fails on a full disk (✔ fixed). Filled to the last byte, the engine answers like Podman on Linux: ps, inspect and logs work, create gives ENOSPC, and info fails on Linux too. The earlier difference came from the space each file system leaves after a 1 MiB fill (ext4 188 KB, NTFS 80 KB).
- `fs-layer-missing-files`: Image layer saved with missing files (✔ fixed). On the dev VM, an Alpine image layer unpacked on 2026-11-29 by an older build lacked files (libz.so.1.3.2, /etc/alpine-release) yet counted as complete, so every image built on it failed. In CI a pull killed mid-unpack never left such a layer, on the current build or on v0.5.0 (v0.4.0 and older not run); closed as not reproduced, cause on the dev VM unknown.
- `fs-unlink-directory-symlink`: Unlink of a directory symlink fails (✔ fixed). Removing an image whose layers hold links to directories (Debian's /usr/share/doc links) failed on those links, and the engine then refused to start until the store was cleaned by hand; releases v0.5.0 and v0.6.0 have it, windows has the fix since 41b4a33e2.
- `fs-watch-test-flaky`: Watcher test fails now and then (✔ fixed). TestVFSWindowsChangesReachGuest failed about once in 300 runs because the test stopped reading events after two, and one Windows write already gives two; it now waits for the create event itself (0 failures in 2000 repeats). Checking the other suspects found a real bug, fixed too: a guest write time applied late could hide a Windows write and set its time back.
- `ops-cleanup-port-code`: Clean up the port's own code (✔ done · unrated). A review-and-fix pass over the code the Windows port added (its own files in full, only its hunks in upstream files, never third_party): bugs, checks that cannot fail, dead code, leftovers of removed mechanisms, duplication.
- `ops-stage1-dev-vm-new-pin`: Apps checked on the dev VM again (✔ done · unrated). Java, postgres with restart and published port, and nginx are checked once more on the dev VM with the podman-portable build of the new pin.
- `ops-stage2-final-run`: Final speed run in CI (✔ done · successful). The speed rows are measured once more on the final pinned commit, median of 3 runs, raw against gVisor on Linux, with the CPU-loop ratio printed beside each factor.
- `platform-docker-run-hang-clean-machine`: docker run hung after start (✔ fixed). Once in podman-portable CI, a docker run through the launcher, seconds after the launcher had started the engine, did not return for 35 minutes; the rerun passed and no engine log was kept.
- `platform-java-native-slower`: Java slower in native than rewrite (✔ fixed). javac and jshell take 2.4-2.8x gVisor on Linux in native mode but only about 1.8x in the rewrite modes, the opposite of what the modes should give; the cause is not known.
- `platform-large-exec-enomem`: Programs based at 0x200000 fail with out of memory (✔ fixed). Claude Code, opencode and the Python uv downloads load at 0x200000, where Windows keeps each stub's PEB and TEB, so starting them fails with ENOMEM in every mode; their size is not the cause.
- `platform-scan-patches-tables-in-text`: OpenSSL tables in text get patched (✔ fixed). HTTPS from Alpine containers failed in the rewrite modes because the platform patched constant tables that OpenSSL 3.3 keeps among its code, which broke P-256 signature checks; native mode had 19 bytes of the same damage.
- `platform-stub-lockdown-token`: Stubs run under a lockdown token (✔ done · successful). The stub processes that run container code get a Chromium-style lockdown token, a job and process mitigations, so they cannot open the user's files, registry, pipes, other processes or start programs.
- `runsc-unix-forward-eof`: Socket forward lost the end of input (✔ fixed). docker run -i through podman-portable sometimes printed its input and never ended: on Windows AF_UNIX a waiting receive can miss the peer's shutdown, so runsc's unix socket forward never passed the client's end of input to the engine. The forward now polls the socket before each receive.
- `sentry-container-resource-limits`: Container resource limits enforced (✔ done · unrated). The Sentry enforces --memory (out-of-memory kill), --pids-limit and --cpus inside the sandbox and reports real use to podman stats; CPU caps move to Windows job objects per container.
- `sentry-cpu-limit-job-objects`: CPU limits through Windows jobs (✔ done · unrated). Each container's stub processes go into their own nested Windows job object, so --cpus becomes a hard CPU rate cap, --cpu-shares a weight and --cpuset-cpus an affinity, enforced by Windows in every mode.
- `sentry-file-cache-bound`: Bounded file cache returned when idle (✔ done · unrated). The Sentry's file page cache gets a bound and is returned to Windows when containers exit or the engine idles, so reading large files no longer keeps host memory committed.
- `sentry-unenforced-limit-warning`: Warn about limits not enforced (✔ done · unrated). Container flags the engine accepts but cannot enforce (block I/O weight, and any CPU flag the job objects do not cover) print a one-line warning when the container starts.
- `fs-dir-fsync-cost`: Fewer flushes per database commit (✔ done · dead-end). The extra flush per SQLite commit is the directory sync after the journal is created, but it costs a fraction of a millisecond; the commit's cost is the same three file flushes Windows SQLite makes. Directory syncs now use a plain flush, as Windows documents, with their own profile label.
- `fs-host-open-cost`: Fewer host opens per file (✔ done · unrated). Each file an image unpack writes cost the host layer about 13 file opens, and an open costs 1 to 3 ms on the development VM (0.1 ms in CI); now it costs about 5.6.
- `platform-dynamorio-mode`: Optional translated mode (DynamoRIO) (✔ done · mixed). An opt-in mode where selected programs run under DynamoRIO inside the sandbox, so their own memory stays byte-exact. The spike found that DynamoRIO cannot start in the engine: it keeps its thread data in the %gs register, which on Windows belongs to the system. A DynamoRIO build that keeps everything in %fs would be needed, and as measured it would work only on CPUs with FSGSBASE.
- `platform-dynamorio-single-segment`: Single-segment DynamoRIO, unpatched program (✔ done · successful). A build option in the owner's DynamoRIO fork keeps all its TLS in %fs and makes every program syscall from its own text; the engine sees a note on DynamoRIO and leaves the program's memory unpatched, so python, java and javac run byte-exact in the native leg, at 3.4x on a CPU loop and 23x on javac.
- `platform-fde-decoder-resync`: Restart decoding at function starts (✔ fixed). After the OpenSSL fix, the scan still decodes data in gaps between functions without restarting at the next function's start, so a table's last bytes can swallow a real instruction and a table at the edge of a mapped piece can still be patched.
- `platform-rx-anon-data-patched`: Data in mprotected anonymous code patched (✔ fixed). Memory a program writes and then makes read-execute with mprotect is still scanned as code without data ranges, so data next to the code there is changed; JITs that work that way (.NET, V8 with write protection) could break like Java did.
- `platform-stub-network-block`: Stubs without network access (✔ done · successful). Container code in a stub cannot open sockets to Windows or the network directly; today a direct Windows socket call still connects, because a restricted token does not stop the socket driver.
- `ops-integration-v070`: Merge the finished branches (✔ done · successful). The branches that waited for v0.6.0 are merged one at a time with the full gate set after each: isolation, resource limits with their warnings, the stub lockdown, and stub creation with the guest range reserved; then v0.7.0.
- `runsc-unix-forward-serialised`: Socket forward slowed every podman run (✔ fixed). After the fix of the socket forward for lost end of input, every podman run through the forwarded unix socket took about 1.7 s longer, in every mode, which pushed the steady postgres start over its 3x limit. The forward's sockets let only one call run at a time, so each answer waited for the other direction's pending read. They are now created for concurrent calls.
- `ops-engine-working-set-v070`: Engine memory grew since v0.6.0 (✔ fixed). The engine's working set on the dev VM after the app check is 744-819 MB in v0.7.0 against 567 MB in v0.6.0; find what grew and cut it.
- `ops-merge-speed-gate`: Merge speed gate against release (✔ done · unrated). Judge a merge by its speed against the last release's engine built in the same job on the same runner, not by raw factors against a Linux runner whose CPU differs; a run on a too-slow runner is VOID and is rerun.
- `platform-upx-anon-rx-segv`: UPX stub patches its stage 2 (✔ fixed). A program packed with UPX 4 died in every mode: its stub decompresses stage 2 from compressed bytes in its own page, and the platform had patched syscall and %fs look-alikes in those bytes when the page first ran. Such pages are now patched only where the running code reaches.
- `fs-host-atime`: Host access time for the image store (✔ done · unrated). Store files keep a real Windows access time, so a Temp cleaner does not see freshly pulled image files as months unread.
- `fs-podman-run-flush-count`: Count flushes of one podman run (✔ done · successful). Each podman run makes 33 disk flushes on Windows, the same as Podman on Linux (its SQLite state database); the engine adds none, and a slow disk makes them cost seconds.
- `fs-podman-sqlite-durability-decision`: Cut Podman's database flushes? (✔ done · n/a). The owner decides whether to keep Podman's 33 database flushes per run (Linux durability), patch Podman to WAL with NORMAL sync, or let the engine skip flushes on the store at the risk of a corrupt database after a Windows crash.
- `fs-sqlite-wal-host-folder`: Prove SQLite WAL on host folders (✔ done · successful). Check in CI that SQLite in WAL mode works on the engine's Windows folder with several processes, killed writers and a hard-killed engine, before Podman is switched to it.
- `ops-upstream-merge-2026-12`: Upstream merge, December 2026 (✔ done · unrated). Take in the 259 upstream gVisor commits the weekly merge could not merge on its own (conflicts on 2026-12-07).
- `platform-fxsave-avx-state-lost`: FP state follows XCR0 in fxsave mode (✔ fixed). In rewrite-fxsave mode on a CPU with AVX, programs that find AVX through CPUID lost their upper vector registers on signal return and fork; the engine now saves the state in the format the OS enabled.
- `platform-textcache-bound`: Measure the patched-text cache bound (✔ done · mixed). A bigger patched-code cache saves about 10% of a podman run in rewrite-fxsave mode but costs about 330 MB more memory; natively it saves nothing.
- `platform-textcache-bound-decision`: Raise the text cache bound? (✔ done · n/a). The owner decides whether the engine should spend more memory by default (at most about 330 MB) to make each podman run about 10% faster in rewrite-fxsave mode.
- `platform-textcache-default-256`: Text cache bound 384 MB by default (✔ done · unrated). The engine keeps up to 384 MB of patched program code instead of 128 MB, so a podman run no longer patches the same programs again in rewrite-fxsave mode.
- `workloads-podman-run-phases`: Split one podman run into phases (✔ done · successful). Of a 0.83 s podman run on CI, the container itself runs for about 20 ms; the rest is Podman creating, starting and removing it.
- `net-forwarder-api-auth`: Authenticate the forwarder API (✔ done · successful). Only the engine itself can open and close published ports; a container that calls the forwarder API is refused.
- `net-forwarder-api-probe`: Probe forwarder API from a container (✔ done · successful). A test run from inside a container tries to open an arbitrary host port and to close another container's port through the gateway forwarder API.
- `ops-cleanup-2026-12`: Clean up the platform after v0.7.0 (✔ done · unrated). A review-and-fix pass over the platform after v0.7.0: bugs, compare-only switches, experiments that stayed, stale workflows, and the split of the largest files.
- `platform-appcontainer-stubs-default`: AppContainer stubs by default (✔ done · n/a). The owner decides whether stubs run as AppContainers by default (WINSTUB_SANDBOX=appcontainer), which also keeps container code off the network and the machine's registry.
- `platform-upx-tool-missed-syscall`: UPX itself dies on an unpatched syscall (✔ fixed). The upx program itself (UPX 4.2.4, packed by UPX) runs in all three modes, so a podman build can pack programs with it.
- `ops-release-v080`: Release verdict for v0.8.0 (✔ done · mixed). v0.8.0 of podman-portable, pinned to 563a8c9065, passed every release gate except one isolation row now listed as a known issue, and shipped with two known issues: silent corruption after a lost %fs base in native mode, and an unremovable container when the Linux store fills to exactly zero with the reserve off.
- `ops-stale-branches`: Delete merged branches (✔ done · unrated). Remove the merged and abandoned branches (about 135 in gvisor-windows, 16 in podman-portable) and the scratchpad worktrees, keeping the main branches and open work.
- `platform-fs-return-window-flaky`: Rare fault-window test failure (✔ fixed). TestFSReturnIntoWindow failed once in a native ci leg (got signal 11 instead of the add's fault) and passed 50 repeats in every mode afterwards; parked until it recurs.
- `platform-memory-release-test-flaky`: Memory release test reads host commit (✔ fixed). TestMemoryRelease failed once because it reads the system-wide commit charge, which other processes on the runner move; make it measure the engine's own memory.
- `platform-stub-blocked-by-defender`: Defender blocks the stub process (✔ fixed). Since 2026-11-29 01:00 Microsoft Defender on the development VM flags the stub executable runsc starts (Behavior:Win32/DefenseEvasion.A!ml) and blocks it, so no engine starts there, v0.4.0 included; runsc reported this as "out of memory".
- `platform-native-fs-base-lost-silent`: Lost %fs base can corrupt silently (✔ fixed). High priority: in native mode Windows drops a stub thread's %fs base to 0 on plain context switches, and a guest %fs access then goes to its bare operand address; when that address is mapped the guest reads or writes the wrong memory with no fault, so data can be corrupted silently.
- `runsc-container-running-after-exit`: Exited container still shows running (✔ fixed). After ClickHouse's server exits, Podman still reports its container as running while crun says it is not running, and podman stop fails.
- `sentry-keyring-release`: Free keyrings in the Sentry (✔ done · unrated). The Sentry frees keys and keyrings when they are no longer used, so the engine can stop running with keyring = false and containers get their own session keyring as on Linux.
- `sentry-meminfo-windows`: Guests see a fixed 2 GB (✔ fixed). /proc/meminfo shows 2 GB total memory on Windows whatever the host has, so Java without -Xmx and database tuning size themselves too small.
- `platform-native-fs-near-veneers`: Veneers near each library (✔ fixed). Native mode with ADR 0058 runs the JDK image's glibc errno store (page offset 0xba2) in the debugger on every run: it has no window and no padding in reach, which keeps Java's 8-thread row at about 1.26x of v0.8.0 (known in the merge gate, native column, up to 1.40x).
- `platform-java-threads-since-v080`: Java threads slower since v0.8.0 (✔ fixed). Java's 8-thread test runs about 1.1 to 1.2x slower than v0.8.0 in native mode even with the %fs veneers off, so something merged since v0.8.0 costs time on that row.
- `platform-patch-cache-disk`: Patched-text cache on disk (✔ done · unrated). The engine keeps its patched program code in the user's cache folder, so the next engine start, also after a reboot, takes patches from disk instead of patching again.
- `sentry-abs-sleep-wakes-early`: Absolute sleep looked early (test) (✔ fixed). A guest's clock_nanosleep with an absolute CLOCK_MONOTONIC deadline returned about 3.7 ms before the deadline on Windows; POSIX forbids an early return.
- `platform-lazy-piece-ends`: Same text pieces every start (✔ fixed). The same program should be cut into the same patch pieces on every run, so cached patches keep matching after an engine restart and on warm runs.
- `ops-release-v090`: Release v0.9.0 (✔ done · mixed). podman-portable v0.9.0, pinned to e0f430af0d, published as a pre-release with one CI gate red (a single exec that never returned, 1 in 38 runs) and a livelock under heavy exec load, also in v0.8.0, as its prominent known issue; the app check on the owner's PC passed.
- `ops-release-v090-gates`: Release gates for v0.9.0 (✔ done · mixed). The release candidate (podman-portable acda31ff46, pinned to e0f430af0d) passed every gate but one: a single exec that never returned in 38 Windows acceptance runs, against none in 35 on v0.8.0. Speed and stress pass; a livelock under heavy exec load, also in v0.8.0, ships as a known issue.
- `ops-acceptance-exec-timeout-snapshot`: Snapshot the engine on exec timeout (✔ done · unrated). When an acceptance exec hits its timeout, take a snapshot of the engine (goroutine stacks, stub and conmon states) before killing it, so a repeat of the rare hang names its cause.
- `platform-fast-scan-decoder`: Fast length path in the scan (✔ done · unrated). The first start of a large program spends most of its patching time decoding instructions; a small, conservative length decoder in the scan, deferring to x86asm for everything it does not model, makes ClickHouse's first-time patching 2.6x faster.
- `platform-stub-spin-under-exec-load`: Stubs spin under heavy exec load (✔ fixed). About 500 or more API execs within 5 minutes leave about two conmons per exec alive for Podman's 300 s exit delay, so the engine holds 1,000 or more stub processes; when the Sentry falls behind, the stubs spin and take every core and the engine wedges. Also in v0.8.0; v0.9.0 ships with it as a known issue.
- `platform-vdso-reader-bound`: Bounded vDSO clock-read retry (✔ fixed). The vDSO's clock read retries without a system call while the Sentry's parameter write is open. On Windows the readers compete with the Sentry for the CPU at the same priority, so a writer descheduled even briefly inside the write can leave hundreds of guest threads spinning until a scheduler round gives it the CPU back. Bound the retry: after N reads of an odd count, make the clock_gettime system call instead, which blocks in the Sentry rather than spinning.
- `net-network-create-netlink-dump`: Network create fails after 70 (✔ fixed). On one engine, after about 70 compose projects (each creates and removes a network) every further network create fails with "netlinkrib invalid argument" until the engine restarts.
- `ops-release-v0100`: Release v0.10.0 (✔ done · mixed). podman-portable v0.10.0, pinned to de51ae726f, as a pre-release with the engine stuck at the host-commit edge as a known issue; the app check on the owner's PC before publishing.
- `ops-release-v0100-gates`: Release gates for v0.10.0 (✔ done · mixed). The release candidate (podman-portable 68be9593ca, pinned to de51ae726f) passed every gate but one cleanstorm leg, where the engine stayed stuck at round 700, the host-commit edge (3 of 11 legs stuck there, 1 gated); speed 0 FAIL, 60-min stress no hang; the exec-load livelock of v0.9.0 is fixed.
- `platform-fs-unrewritten-sites-silent`: Unrewritten %fs sites can corrupt silently (✔ fixed). An %fs instruction the patcher never rewrites (JIT or other writable-executable memory, lazy anonymous text, data-like gaps outside the FDEs, encodings the rewriter cannot take apart) runs with base 0 in rewrite mode every time, and in native mode whenever Windows dropped the base; if its bare operand is mapped it reads or writes the wrong memory without a fault.
- `platform-vdso-raw-alias-test`: vDSO check misreads aliased raw clock (✔ fixed). The vDSO check (vdso/test/vdsotest.c, job vdso) expected a held parameter write to fall back to the host's monotonic clock for CLOCK_MONOTONIC_RAW when the page aliases it, but the fallback asks for the raw clock; on a host whose raw and monotonic clocks drift more than a second apart the check fails though the vDSO is right.
- `platform-stub-commit-per-process`: Host commit per guest process (✔ fixed). Each guest process costs about 6 MB of host commit as an idle sleep, about 9 MB as an idle conmon and about 20 MB on average at the peak of a cleanup storm; about 1,400 such processes reach the commit limit of a 16 GB runner, and runsc then dies with out of memory (VirtualAlloc errno 1455), sometimes taking the runner down. Find what each stub and its Sentry state commit and cut it.
- `ops-cleanup-v0110`: Clean up before v0.11.0 (✔ done · unrated). A review-and-fix pass over everything since v0.10.0 in both repos (bugs, leftover diagnostics, duplication, stale docs), and the merged branches removed.
- `ops-release-v0110`: Release v0.11.0 (✔ done · mixed). podman-portable v0.11.0, pinned to 370605f79f, as a pre-release with the round-700 stuck engine and the slower healthchecks on the owner's fxsave PC as known issues.
- `ops-release-v0110-gates`: Release gates for v0.11.0 (✔ done · mixed). The v0.11.0 candidate (podman-portable e0e6480b9f, pinned to 370605f79f) runs every release gate of v0.10.0: ci in all modes and Linux, isolation probes, all workloads, agent-workspace, the release speed gate with the 60-minute stress, and a check-by-check comparison with v0.10.0.
- `sentry-android-parity`: Linux parity fixes Android's init needs (✔ done · successful). Small Linux-parity fixes that redroid's init hits before binder (security.* xattrs on tmpfs, two sysctls, sysfs remount EBUSY, securebits lock bits, uevent netlink groups, PSI, /dev/hw_random, kmsg, memfd seals, reboot in a pid namespace), each tested natively and under runsc.
- `platform-commit-edge-stuck-engine`: Engine stuck at the commit edge (✔ fixed). At the host-commit edge (cleanstorm round 700: 700 execs whose cleanups fire together, about 1,400 engine processes on a 16 GB runner) the engine stopped answering for minutes and could stay stuck; the cause was every stub's debugger loop polling every 100 ms on a goroutine locked to its thread, which filled the Go scheduler's run queue. The loops now wait without a timeout.
- `sentry-loop-ext4`: Loop devices and read-only ext4 (✔ done · successful). Loop block devices and a read-only ext4 driver in the Sentry, so Android's apexd can mount its APEX images and redroid runs unmodified.
- `platform-boringcrypto-patched-hash`: BoringCrypto self-check over patched code (✔ done · successful). In rewrite mode the engine patches guest code, which breaks BoringSSL's FIPS self-check (an HMAC over its own code); the engine recomputes the expected value over the patched code and writes it into the process's private copy, so Android's crypto starts (ADR 0084, option B).
- `platform-fs-census-guest-miss`: FS census guest cases miss sometimes (✔ fixed). The sentry-guests cases tlsmat_<libc>_anon_census, which expect the FS poison census to catch an unrewritten %fs access, sometimes print 'tlsmat anon wrong' and fail the guest job in a rewrite leg.
- `platform-guest-gs-base`: Guest GS base spike (✔ done · successful). Android's compiled Java code reaches ART's runtime through %gs on almost every call (about 753,000 sites in 142 compiled files); before choosing how the engine serves %gs (rewrite like %fs, the real GS base in native mode, or a hypervisor), a CI-only spike checks whether Windows keeps a user GS base set with wrgsbase across context switches (ADR 0086).
- `platform-kill-waits-for-exit`: Untimed debugger wait slows container start (✔ fixed). Since the debugger loops wait without a timeout (merged after v0.11.0), starting a container while another container's busy processes in a CPU job held every CPU took 12 to 25 s instead of about 1.5 s; the stubs in a CPU job now keep their 100 ms polls, which restores it (0.6 to 2.2 s), and idle stubs still cost nothing.
- `platform-guest-gs-rewrite`: Guest %gs rewritten in file-backed code (✔ done · unrated). The engine rewrites every %gs instruction of the guest's file-backed code (ART's compiled Java code calls its runtime through %gs) and Android runs with its JIT off, so Java processes start on Windows.
- `platform-guest-layout-art-asan`: Guest ranges free for ART and ASAN (✔ done · unrated). winstub's reserved guest holes (veneer areas, the Windows loader window, the stub's first PEB/TEB/stack block) move out of the address ranges ART and ASAN need, so Android's runtime and ASAN builds can map there (ADR 0085).
- `sentry-android-nested-gaps`: Android nested in the pp engine (✔ done · unrated). Redroid as a Podman container inside podman-portable's Linux engine (the product topology) instead of the sandbox's root container: what differs from bare runsc.
- `sentry-android-hostnet-engine-death`: Double NAT panics the Sentry (✔ fixed). When a network stack has both legacy iptables rules and an nftables NAT chain, a locally sent packet goes through both NAT paths and the second one panics the Sentry, which ends the whole engine. Any container with NET_ADMIN on the engine's own network (for example --network host) can cause it once netavark has set up a bridge; Android's netd did.

</details>

<details><summary><b>Nov 2026</b>: 149 done, 7 abandoned</summary>

- `fs-attribute-cache`: Faster stat walks on host folders (✔ done · mixed). A git-status-like walk of 20000 files takes 1.2-2.4 s through the host folder; an attribute cache fed by the change watcher would bring stat near native.
  - Cold stat walk on a fresh mount is still about 4x native, 99-105 us per file (2026-11-26)
  - erofs xattrs and a persistent safe-save index added (2026-11-26)
  - Watched cache made opt-in (cache=watched); overflow drops the whole cache (2026-11-26)
- `fs-change-notifications`: Windows changes reach the guest (✔ done · successful). Edits made on Windows invalidate the Sentry's caches and arrive in the guest as inotify events.
- `fs-compat-layer-not-boundary`: Compatibility layer, not security boundary (✔ done · n/a). The sandbox may open the user's files directly with the user's rights; it isolates containers from each other, not from the user.
- `fs-handles-do-not-block-users`: Files stay editable on Windows (✔ done · successful). The Sentry holds Windows file handles only briefly, so editors and git can still rename and delete files.
- `fs-linux-metadata-on-ntfs`: Linux file metadata on NTFS (✔ done · successful). Owner, mode bits, symlinks and special files survive on NTFS, using a fixed owner and alternate data streams.
- `fs-persistent-image-storage`: Test persistent image storage (✔ done · mixed). Find a writable filesystem inside the sandbox that survives a restart, and how fast each option is.
- `fs-persistent-storage-choice`: Choose the persistent storage (✔ done · n/a). Decided: persistent data lives as real files in a Windows folder, with Linux metadata in an NTFS stream.
- `fs-root-filesystem-source`: Root filesystem from an erofs image (✔ done · successful). The guest's root filesystem comes from an unpacked OCI bundle directory on Windows.
  - Booting from the image fails until the platform maps non-memory-file pages (2026-11-26)
- `fs-rootfs-import`: Bring container images onto NTFS (✔ done · n/a). Decided: the sandbox root is a read-only erofs image with an overlay on top; persistent data such as Podman storage lives in Windows folders.
- `fs-safe-save-keeps-metadata`: Editor safe-saves keep Linux metadata (✔ fixed). An editor's safe-save replaces the file, which drops its metadata stream, so the guest falls back to the mount defaults for mode and owner.
- `fs-standard-user-delete-rights`: Deletes fail for standard users (✔ fixed). On a host folder as a standard Windows user, rename over an existing file, rmdir and unlink fail with permission denied; Podman cannot extract layers or write images.json.
- `fs-windows-directfs`: Open Windows files directly (✔ done · successful). The Sentry opens NTFS files itself for bind mounts, with its own caches, instead of going through a file protocol.
  - Per-directory case sensitivity works without admin on empty folders (2026-11-26)
  - FIFO, socket and block device opens return ENXIO (2026-11-26)
- `net-bridge-networking`: Bridge networking inside gVisor (✔ done · successful). Podman's default network creates a bridge and veth pairs over netlink; gVisor lacks part of that, so it fails today. Fix it in gVisor itself, first on Linux, then it carries over to Windows.
- `net-netstack-windows-link`: Netstack to Windows sockets (✔ done · successful). gVisor's own TCP/IP stack sends guest traffic out through ordinary Windows sockets, like a user-space NAT.
  - Library-tested only: no guest process has used the NAT yet (2026-11-26)
- `net-nftables-thread-safety`: Make nftables safe for concurrent use (✔ fixed). Podman 6's netavark only speaks nftables, and gVisor's nftables package says it is not thread-safe, so --nftables stays off by default.
- `net-port-forwarding`: Publish guest ports on localhost (✔ done · successful). A port opened in the guest becomes reachable on the Windows machine's localhost.
- `ops-borrow-code`: Borrow code, check licenses later (✔ done · n/a). Code from other projects may be reused; its origin is recorded so the owner can review licences later.
- `ops-linux-tests-on-actions`: Run Linux tests on GitHub Actions (✔ done · n/a). Everything that needs a Linux host runs on GitHub's hosted runners.
- `ops-name-and-fork`: Name it gvisor-windows (✔ done · n/a). The project is an unofficial fork of gVisor's Go branch called gvisor-windows.
- `ops-phase0-go-no-go`: Go or no-go after Phase 0 (✔ done · n/a). Go: the owner asked for the full project; ADR 0004 lists the conditions.
- `ops-podman-only-the-bar`: Podman only as the bar (✔ done · n/a). The project is gVisor for Windows hosts; Podman is only the workload that shows enough features work.
- `ops-syscall-test-strategy`: Choose how to run gVisor's tests (✔ done · n/a). The Go branch ships no tests; decide whether gVisor's unit and syscall tests run from a master checkout with Bazel or get ported.
- `ops-windows-ci-standard-user`: Windows CI as a standard user (✔ done · successful). CI on windows-latest creates a standard user and runs every Windows test as that user.
- `platform-4k-section-views`: Test 4 KB section views (✔ done · successful). Check whether Windows can map shared memory at the 4 KB steps Linux programs expect, instead of 64 KB.
- `platform-busybox-on-windows`: Run busybox under the Sentry (✔ done · successful). First end-to-end milestone: gVisor's kernel runs an unmodified busybox shell on Windows.
- `platform-controller-wakeups`: Controller waits without busy polling (✔ done · successful). The prototype controller polls all stubs on one thread and starves guests on small machines; replace it with spin-then-wait hand-offs per stub thread.
  - Remaining 8-9 %fs repairs per Go run follow debug events, which stop all threads (2026-11-26)
- `platform-debug-event-cost`: Measure debugger fault handling (✔ done · successful). Measure what handling a guest fault as debugger costs without touching thread context, how many events a process start makes, and whether many stubs can be debugged at once.
- `platform-elf-alignment-survey`: Survey ELF segment alignment (✔ done · successful). Count how often program files place code at addresses Windows cannot map directly (64 KB alignment).
- `platform-exception-stack`: Check what exceptions do to stacks (✔ done · successful). Windows writes exception data onto the faulting thread stack; check whether that destroys data Linux code keeps there, and what happens on unmapped stacks.
- `platform-fast-process-start`: Start guest processes fast (✔ done · very-successful). A guest process takes 280-560 ms to start through the Sentry, against 18 ms for a bare stub; profile the gap and keep a pool of ready stubs.
  - Merged head: glibc hello 35 ms median, shell pipelines 150-170 ms (2026-11-26)
- `platform-faults-per-exec`: Count page faults per exec (✔ done · successful). Count how many page faults gVisor takes for one fork plus exec on Linux; times the debugger cost this gives the Windows process-start cost.
- `platform-fp-state`: Save and restore FPU and SSE state (✔ done · successful). Guest floating-point and vector registers must survive every switch into the Sentry and back; the platform does not carry them yet.
- `platform-fs-base-repair`: Restore the TLS register after switches (✔ done · unrated). The stub sets the guest thread-local register on every return to the guest; losses from preemption arrive as debug events and the Sentry restores it.
- `platform-map-files-without-sections`: Map files not in the memory file (✔ fixed). The platform can only map pages of the Sentry memory file; erofs image pages (and any other memmap.File) make the guest fault on its first instruction.
- `platform-memory-release`: Give freed guest memory back (✔ fixed). Decommitted guest memory only partly leaves the working set and never reduces commit charge, because pages stay committed in 1 GB sections.
- `platform-page-verification`: Scan code pages for syscalls (✔ done · successful). Before guest code may run, each page is scanned for syscall instructions; patchable sites become jumps into the stub trampoline, the rest are made to fault into the debugger.
  - Views must be mapped RWX and lowered, raising map cost to 7.9 us per page (2026-11-26)
- `platform-restricted-stub`: Restrict the stub process (✔ done · mixed). Check that the process running Linux code can be locked down, so a missed system call does little harm.
  - Low-integrity child dies at startup on the hosted runner, 0xC0000142 (2026-11-26)
- `platform-retire-prototype`: Retire the stub prototype (✔ done · successful). The prototype under tools/windows/stubproto duplicates the platform code; once its test guests run under the Sentry, delete it.
- `platform-static-guest-from-memory`: Run a static guest from memory (✔ done · successful). Thinnest end-to-end slice: the Sentry on Windows runs one embedded static program from its own memory filesystem, without host files, network or threads.
  - Process start through the Sentry 280-560 ms, fork +260-410 ms (2026-11-26)
- `platform-stub-controller`: Stub and controller prototype (✔ done · successful). The Sentry debugs a tiny Windows stub process that runs a static Linux program; patched syscalls arrive over shared memory and faults as debug events.
  - Patched syscall 0.30 us, ud2 path 60 us, process start 17.7 ms, fork 19.8 ms (2026-11-26)
  - Trap table moved to 0xB0000: Windows maps fixed regions at 0x10000-0x94000 (2026-11-26)
  - One view per 4 KB page: parts of a view cannot be unmapped (2026-11-26)
- `platform-syscall-fast-path`: Patch syscall sites into jumps (✔ done · successful). Syscall sites are patched like gVisor's usertrap into a jump through a table at 0x60000, so syscalls never raise an exception.
- `platform-syscall-site-survey`: Survey patchable syscall sites (✔ done · mixed). Count how many syscall instructions in real images can be patched into jumps, and how many would need the slow debugger path.
- `platform-tls-register`: Set the TLS register (✔ done · mixed). Check whether a normal Windows program can set the register Linux programs use for thread-local data; without it native execution fails.
  - Fails on the QEMU-guest dev machine without FSGSBASE (2026-11-26)
  - Base lost on every deschedule, repaired by a fault handler (2026-11-26)
- `platform-trap-cost`: Measure syscall trap cost (✔ done · successful). Measure what it costs to catch one Linux system call on Windows and hand it to another process.
- `platform-veh-on-guest-stack-unsafe`: Exceptions overwrite guest stacks (✔ fixed). Windows writes about 3 KB of exception data below the faulting thread stack pointer, so in-process handlers can corrupt Linux code; faults must go to the Sentry as debugger instead.
- `platform-winstub`: Windows platform for the Sentry (✔ done · successful). gVisor's platform interface implemented for Windows: address spaces, context switches and syscall delivery through stub processes.
  - Six platform tests pass with the real memory file (2026-11-26)
- `platform-zpoline-hooks`: Hook syscalls like zpoline (✖ dead end). Rewriting each syscall into a call to a trampoline at address 0 cannot work on Windows.
- `research-file-protocol`: Reach host files over a protocol (✖ dead end). Serving Windows files to the sandbox over NFS, 9P or gVisor's lisafs was rejected: the sandbox runs on the same machine and can open them itself.
- `research-flinux-translation`: Translate syscalls like flinux (✖ dead end). Mapping each Linux call onto a Windows call cannot provide what containers need, such as namespaces and cgroups.
- `research-gvisor-base`: Pick gVisor as the base (✔ done · unrated). Of all ways to run Linux code on Windows without admin, gVisor's user-space Linux kernel is the only one that already runs containers.
  - Low addresses unmappable for a standard user, so zpoline cannot work (2026-11-26)
  - Sandbox side measured: 265 packages, 88 using Linux host calls (2026-11-26)
  - gVisor's gofer uses lisafs, not 9P; directfs exists (2026-11-26)
- `research-gvisor-benchmark`: Benchmark gVisor against native Linux (✔ done · successful). Measure how much slower process start, small files and CPU work are inside gVisor than natively.
- `research-lkl-nommu`: Revive LKL or nommu UML (✖ dead end). Running the real Linux kernel as a library was rejected: without memory management it cannot fork, and its Windows support is gone.
- `research-qemu-emulation`: QEMU software emulation (✖ dead end). Emulating a whole computer in software works but is several times slower, so it is no base for the port.
- `research-unkernel`: Build on unkernel (✖ dead end). Linux compiled to WebAssembly runs anywhere, but it always emulates the programs, so it cannot reach native speed.
- `research-whpx-this-machine`: Test WHPX on this machine (✖ dead end). Check whether QEMU can use the Windows hypervisor here without admin, as a fast stopgap.
- `runsc-container-on-windows`: Run a container with runsc (✔ done · successful). The main goal: gVisor's runtime runs an OCI container on Windows for a standard user, with no admin, VM, WSL or Hyper-V.
- `runsc-measure-cli`: Measure runsc's command side (✔ done · successful). Measure how much of runsc's container management (commands, sandbox, gofer, cli) is Linux-only.
- `runsc-windows-boot`: Boot runsc on Windows (✔ done · successful). runsc's real boot path on Windows (spec, mounts, stdio, network) replaces the test harness that builds the kernel by hand.
  - Each runsc run takes 0.4-0.5 s (2026-11-26)
- `runsc-windows-commands`: Choose runsc commands for Windows (✔ done · n/a). Decide which runsc commands the Windows build supports first and how it is driven.
- `sentry-dynamic-elf-and-exec`: Dynamic programs, exec and pipes (✔ done · successful). Run dynamically linked programs with their interpreter and shared libraries, exec a second program, and connect processes with pipes.
- `sentry-fault-recovery`: Port fault recovery to Windows (✔ done · successful). The Sentry's safe copies of guest memory recover from access violations on Windows instead of crashing.
- `sentry-go-fault-recovery`: Recover faults in Go (✔ done · successful). Check that the Go kernel process can survive reading bad guest memory on Windows, as it does on Linux.
- `sentry-host-stdio-and-tty`: Guest terminal and stdio (✔ done · successful). A guest program's input, output and terminal connect to the Windows console (ConPTY), including Ctrl-C.
- `sentry-memory-file-sections`: Guest memory on Windows sections (✔ done · unrated). The Sentry's memory file becomes Windows section objects, one per 1 GB chunk.
- `sentry-threads-and-signals`: Guest threads and signals (✔ done · successful). Multi-threaded guests (such as Go programs) get one stub thread per guest thread, with signals delivered correctly.
  - A new process inside a guest costs 0.9-1.2 s; busybox pipelines take 3.3-3.8 s (2026-11-26)
- `sentry-unix-shim`: Make Linux names resolve on Windows (✔ done · successful). A Windows copy of x/sys/unix defines the Linux constants and types and stubs the calls, so the Sentry compiles with few edits.
- `sentry-windows-build`: Sentry builds for Windows (✔ done · unrated). gVisor's kernel compiles as a Windows program, with host-specific parts stubbed out.
  - GOOS=windows build of runsc/boot succeeds, CI green (2026-11-26)
- `workloads-acceptance-test`: Write the Podman acceptance test (✔ done · unrated). One test of ten steps defines when Podman counts as working: pull, run, build, mounts, ports, compose, restart, isolation.
  - Native Podman baseline passes all 10 steps (2026-11-26)
- `workloads-acceptance-test-windows`: Acceptance test for Windows (✔ done · unrated). The ten acceptance steps written for Windows, driving the stock Podman and docker clients.
- `workloads-bar-host-network`: Does host networking meet the bar (✔ done · n/a). Decided: host networking is only an interim state; -p and compose service names are required.
- `workloads-gvisor-bridge-netlink`: Bridge networking fails in gVisor (✔ fixed). netavark dies on setsockopt(NETLINK_DUMP_STRICT_CHK) (ENOPROTOOPT) and then on RTM_SETLINK with NLM_F_CREATE (EINVAL); nftables (NETLINK_NETFILTER) is only enabled by a test-only flag.
- `workloads-gvisor-cgroupfs-readonly`: Cgroup filesystem mounted read-only (✔ fixed). With Podman managing cgroups, crun cannot write cgroup.subtree_control because gVisor mounts /sys/fs/cgroup read-only; a remount makes it pass.
- `workloads-gvisor-port-publishing`: Port publishing untested in gVisor (✔ fixed). Publishing container ports with -p and service-name lookup in compose never worked or were never exercised inside gVisor.
- `workloads-podman-api-named-pipe`: Podman API on a named pipe (✔ done · unrated). Expose the Podman engine API on a Windows named pipe owned by the user, instead of a loopback TCP port.
- `workloads-podman-on-gvisor-linux`: Podman on gVisor on Linux (✔ done · mixed). Run the acceptance test on stock gVisor on Linux; whatever fails there is a gap in gVisor itself, not in the port.
- `workloads-podman-probe`: Probe Podman inside the sandbox (✔ done · unrated). Right after busybox works, run podman --version and podman info inside the sandbox; their failures are the real gap list.
- `workloads-strict-bar-linux`: Strict bar on stock gVisor (✔ done · mixed). Find out what stock gVisor on Linux needs for -p port publishing and compose service names, across Podman versions and network modes.
- `fs-case-sensitivity-without-admin`: Case-sensitive names without admin (✔ fixed). A standard user on the hosted runner cannot set per-directory case sensitivity (access denied), so Linux images with names differing only in case need another way, without an admin setup step.
- `fs-copied-file-too-short`: Copied library reads as too short (✔ fixed). "libc.so.6: file too short" in podman build was an unpatched read syscall at a MapFile seam in Debian ld.so; a gofer change fills whole executable VMAs, which fixes bind mounts; from the root folder it still needs the platform seam fix. apt renames on the storage folder still fail intermittently. Latest: dpkg cannot stat the archive apt just moved under /tmp/apt-dpkg-install-*. The root-folder loader case is fixed by the platform (padding before __read_nocancel).
- `fs-disown-children-nil-deref`: Nil dereference in gofer invalidation (✔ fixed). The Sentry panics with a nil dereference in gofer dentry.disownAllChildrenForInvalidation during the bench test in rewrite-mode CI legs.
- `fs-flaky-negative-cache-test`: Flaky negative-cache test on host folders (✔ fixed). TestVFSNegativeCacheAndQuickChange failed once on windows-fs after passing on the previous head; a timing race in the change watcher or the test.
- `fs-host-folder-mtime-resolution`: Host-folder writes keep the old mtime (✔ fixed). On host folders 45-60% of consecutive writes report the same mtime as the previous one (tmpfs: none), which can hide changes from tools that compare mtimes.
- `fs-layer-store-corrupt-after-restart`: Layer store unreadable after restart (✔ fixed). After a failed apt build, a layer directory (.../var/cache/apt/archives) cannot be removed ("directory not empty") although the Sentry lists it as empty; c/storage retries that removal on every load and fails the whole store, so steps 9-10 fail after the restart.
- `fs-layers-empty-on-slow-host`: Empty file read during a replace (✔ fixed). On the slow development VM, aptrename saw an empty layers.json in 2 of 5 runs while another process replaced it, which atomic replace should rule out.
- `fs-overlay-native-diff`: Fast layer diffs with overlay (✔ fixed). With overlay, c/storage's native-diff probe fails ("opaque flag erroneously copied up"), so it computes layer diffs the slow way.
- `fs-overlay-upper-on-host-folder`: Overlay with a host-folder upper layer (✔ fixed). Podman uses the slow vfs storage driver because native overlay with its upper layer on a Windows folder fails c/storage's probe: removing a directory in the merged view returns "directory not empty".
- `fs-persistent-storage-impl`: Storage that survives restarts (✔ done · unrated). Implement the chosen writable filesystem so data inside the sandbox outlives a restart.
- `fs-unix-sockets-on-host-folders`: Unix sockets on host folders (✔ fixed). Binding a Unix socket on a Windows folder and connecting to it (by path or via /proc/self/fd) is refused, so Podman cannot reach conmon's attach socket.
- `ops-ci-build-once`: Build once, run suites on demand (✔ done · unrated). One ci.yml builds runsc.exe and the test binaries once and calls every Windows suite; worker branches start no runs and dispatch only what they need. About 62 to 40 job-minutes per push.
  - Owner decision: CI on push only, no scheduled test runs; repeats are dispatched when needed (2026-11-28)
  - Artifacts: one download per run (runsc-windows-amd64-<shortsha>), job hand-offs as tmp- with 1-day retention or from cache, logs only on failure with results in job summaries (2026-11-28)
- `ops-portable-packaging`: Portable zip, no installer (✔ done · unrated). Ship runsc for Windows as a zip or per-user installer that needs no admin.
  - CI uploads a runsc-windows-amd64-<shortsha> package (runsc.exe, hello bundle, README, NOTICE, LICENSE) on each push to windows (2026-11-27)
  - Published gvisor-windows v0.1.0 (pre-release, runsc for Windows and Linux) from release run 46093187743 and podman-portable v0.1.0 (single exe and zip) (2026-11-28)
  - Published gvisor-windows v0.2.0 by hand from the gated assets of release run 46110083701: its publish step was refused because workflow files on windows changed during the gates; podman-portable v0.2.0 and v0.3.0 were published by its release workflow (2026-11-28)
  - podman-portable v0.4.0: the engine pipe name carries the user (a constant name blocked a second user on one machine); two-user isolation tests on Windows and Linux (2026-11-28)
  - Release dry run after the artifact renames passed every gate and built release-assets (run 46148937476) (2026-11-28)
- `ops-syscall-tests-on-windows`: gVisor syscall tests on Windows (✔ done · mixed). gVisor's own syscall test suite runs against the Windows port to show which Linux calls work.
  - Linux runsc 81.5%, Windows with network 77.3% of 14620 cases (2026-11-27)
- `ops-upstream-merges`: Merge upstream gVisor regularly (✔ done · successful). Regularly take in upstream gVisor's Go branch so the port does not drift.
- `platform-avx-on-non-avx-cpu`: glibc runs AVX code on a non-AVX CPU (✔ fixed). On the dev VM a static glibc hello dies with SIGILL on vmovd (AVX) in start-up code, although the CPU has no AVX; busybox runs fine.
- `platform-avx512-state-lost`: AVX-512 state lost across stops (✔ fixed). Podman's Go GC crashed at 0xfffffffffffffff8; a likely cause was found: a straddling instruction at a text-piece start swallowed Go's mov %fs:-8 load, now fixed. AVX-512 stays hidden until repeated acceptance runs are clean.
- `platform-exception-dispatch-depth`: Measure exception stack use (✔ done · mixed). How far below the stack pointer Windows writes when it delivers an exception on AVX-512 CPUs, against what Go reserves; safecopy keeps its stack headroom helper.
- `platform-fault-under-fs-jump`: Fault reported under a patch jump (✔ fixed). A fault in an instruction displaced into a veneer can still be reported at an address under the jump; a signal handler returning there with ret would run the jump bytes. No case is known.
- `platform-fs-veneer-capacity`: More room for %fs veneers (✔ fixed). python3 with libpython and libc needs about 8500 %fs veneers against room for about 7000, and 24% of far %fs sites in Rust PIE binaries such as netavark fall back to the 100 us debugger path.
  - A 32 MiB veneer area and PIE load base near it; 1-5% of far sites in high-mapped libraries still use the debugger (2026-11-27)
- `platform-no-fsgsbase-fallback`: Support CPUs without FSGSBASE (✔ done · mixed). On CPUs or VMs without the instruction to set the thread-local register (like the dev VM), rewrite every %fs-prefixed guest instruction into a veneer that reads the base from per-thread storage; chosen automatically by CPUID.
  - Dev VM lacks FSGSBASE, XSAVE, OSXSAVE and AVX; runsc.exe refuses to start (2026-11-27)
  - Static glibc hello still dies with SIGILL on an AVX instruction on the dev VM (2026-11-27)
  - About 1.4 ns more per %fs access in rewrite mode (2026-11-27)
- `platform-own-vdso`: Own vDSO for clock calls (✔ done · successful). Time and CPU queries are answered inside the stub, so they need no trap at all.
- `platform-rare-hang-under-exec-load`: Rare hang under heavy exec load (✔ fixed). A guest that forks many children hangs now and then: about 1 in 50 gopodman runs, and 9 in 48 fork+exec loops through runsc.exe with the exclusive root cache (2 in 48 with the shared cache); the shell waits in wait4 with no child task. Syscall-test runs show the same root: a stub process that never finishes starting (one thread in a kernel wait), and newAS/Release wait forever on it. The Podman engine also hangs in vforkStop (2 of 8 runs): the vfork child never gets its new address space.
  - Debug loop no longer waits forever after TerminateProcess; unverified because CI did not reproduce the hang (2026-11-27)
  - Bounded anchor waits, thread restart and stub abandonment: 98 of 100 pass with the exclusive cache, 16 of 16 shared (2026-11-27)
- `platform-recycle-stubs`: Reuse stub processes across exec (✔ done · very-successful). Each fork+exec starts two stub processes at about 10 ms each; recycling a stub on release and execve and mapping memory up front would cut process start further.
  - Background spare stubs gave no gain: process creation is not the dominant fork+exec cost (2026-11-27)
  - Profile: 100 fork+exec take 2.49 s, 1.33 s with two spare address spaces; 87% of CPU time waits in the debug loop, about 30 access-violation events per exec (2026-11-27)
- `platform-resume-inside-fs-window`: Thread resumed inside a patch window (✔ fixed). In rewrite mode the platform can move a thread out of a veneer to an address inside the patch window; a Go signal handler then returns there and runs nop filler (one engine crash in 16 rewrite runs).
- `platform-rewrite-glibc-init-crash`: Static glibc crashes at start in rewrite mode (✔ fixed). The static glibc fsstress guest dies with SIGSEGV in libc init right after set_tid_address in rewrite mode, every run; native mode runs it.
- `platform-rewrite-heap-corruption`: glibc heap errors in rewrite mode (✔ fixed). In rewrite mode, aptrename dies with free(): invalid size and apt inside builds with segfaults or double free; native mode runs them, so a %fs veneer likely computes or clobbers something wrong.
- `platform-rewrite-mode-slow-engine`: Podman engine stalls in rewrite mode (✔ fixed). With %fs rewriting, the Podman engine answers version after 29-52 s instead of 2 s and then goes silent; no acceptance run completed in 8 tries.
- `platform-split-syscall-unpatched`: Syscalls split across mappings (✔ fixed). A syscall instruction whose two bytes fall into two separately mapped ranges is not found by the scan, so it would reach the Windows kernel.
- `platform-unrewritten-fs-in-library`: Unrewritten %fs site in a library (✔ fixed). In rewrite mode the engine once died at start with SIGSEGV addr=0x28 during a cgo call, which looks like a %fs:0x28 stack-canary access with a zero base in a shared library.
- `platform-unsupported-errno`: Unsupported platform calls return errnos (✔ fixed). arch_prctl(ARCH_SET_GS) and ptrace preparation return a raw error from the platform instead of an errno, so the Sentry panics with "Unknown syscall 158".
- `platform-veneer-address-in-child`: Veneer addresses differ after clone (✔ fixed). A syscall through a relocated veneer returns into the veneer; after clone into a new address space the veneers sit elsewhere, so the child resumes on a zero page and crashes.
- `runsc-sandbox-lifecycle`: Start and stop sandboxes on Windows (✔ done · successful). runsc creates, starts, signals and deletes a sandbox process on Windows that outlives runsc.exe.
- `runsc-windows-lifecycle-commands`: Container lifecycle commands on Windows (✔ done · successful). create, start, state, kill, delete, exec, ps and list need a sandbox process that outlives runsc.exe and a named control pipe; only run and version exist today.
- `sentry-fchmod-std-stream`: fchmod on a standard stream fails (✔ fixed). conmon logs "Failed to chmod stderr" and container logs are lost, so the compose check cannot read them.
- `sentry-netpoll-failure`: Sentry stalls after many socket tests (✔ fixed). After a few hundred socket test cases in one kernel the Sentry dies with "fatal error: runtime: netpoll failed" or stalls; about 1,700 syscall-test cases fail only because of this.
- `sentry-pasta-in-sandbox`: pasta networking inside the sandbox (✔ fixed). buildah RUN uses pasta, which fails: /proc/sys/net/ipv4/ip_local_port_range is missing and switching into the namespace returns EPERM.
- `sentry-profile-small-file-path`: Profile the slow file and exec path (✔ done · mixed). Creating a file on tmpfs costs about 1 ms and a fork+exec 32 ms on Windows; find where the time goes (syscall round trips, page faults, debug events, Sentry work) and fix the top causes.
  - Fork+exec only 1.7-2.1x faster with a pool of ready address spaces; stub creation is the floor (2026-11-27)
- `sentry-timers-and-clocks`: Timers and clocks on Windows (✔ done · successful). The Sentry's clocks and timers run on Windows' high-resolution timers.
- `workloads-buildah-thinks-rootless`: buildah picks rootless isolation (✔ fixed). Without BUILDAH_ISOLATION=oci every build fails in pasta, because buildah resolves the default isolation to rootless inside the sandbox, although euid, uid_map and capabilities all look rootful.
- `workloads-conmon-attach-second-cause`: Second attach-socket failure (✔ fixed). Even with container directories on a tmpfs, Podman's connect to conmon's attach socket is refused; a second cause is not isolated.
- `workloads-conmon-sync-pipe`: conmon sees no data on its sync pipe (✔ fixed). Every podman run fails with "conmon bytes \"\": found \x00": conmon reads nothing from its sync pipe while creating the first container inside the sandbox on Windows.
  - Cause 1 fixed: FIFO opens on host folders were rejected by policy, now in-Sentry named pipes (2026-11-27)
- `workloads-dev-null-eacces`: Rare permission error opening the null device (✔ fixed). Intermittently, apt's unprivileged _apt user gets "cannot create /dev/null: Permission denied" inside a build container, so step 5 fails; dpkg's "cannot stat" of an extracted .deb also still shows up rarely.
- `workloads-end-to-end-speed`: Measure end-to-end speed on Windows (✔ done · mixed). Run the Phase 0 workloads (fork+exec loop, untar of small files, a CPU job) through runsc.exe on Windows and compare with runsc and native on Linux.
- `workloads-isolation-flake`: Isolation step failed once (✔ fixed). Remaining acceptance flakes: step 3 sometimes loses the race between --rm cleanup and attach (podman remote, widened by sandbox slowness), and step 10 once timed out with the engine and a new Go helper idle for 123 s, which looks like the stuck process start.
- `workloads-overlay-userxattr`: Overlay mounts with userxattr rejected (✔ fixed). podman build fails: the Sentry overlay rejects the userxattr option (or the layer setup) when Podman storage sits on a Windows folder.
  - Overlay upperdir must be tmpfs; /var/tmp is now a tmpfs in the engine spec (2026-11-27)
- `workloads-podman-harness`: Serve Podman to Windows clients (✔ done · unrated). The test harness runs the Podman engine on runsc and exposes its API to the stock Windows clients.
  - Podman 6.2.0 pulls and stores images on a Windows folder; steps 1-2 pass (2026-11-26)
  - Runtime -p via the forwarder expose API works as a standard user (2026-11-26)
  - Steps 1, 2 and 7 pass; nginx published with -p answers on 127.0.0.1 (2026-11-27)
  - Eight of ten acceptance steps pass; tty and build remain (2026-11-27)
  - Native: 7 of 8 runs pass every step but the build; no hangs or GC crashes in 16 runs (2026-11-27)
  - Graceful engine stop via runsc kill TERM; GODEBUG and stale env workarounds removed; no GC crash or hang in 16 runs (2026-11-27)
  - Native: steps 1-4 and 6-8 pass 8 of 8; steps 9-10 fail only after a failed build left an undeletable layer directory (2026-11-27)
- `workloads-podman-on-windows`: Podman passes on Windows (✔ done · successful). The bar for enough features: an unmodified Podman engine passes the acceptance test on gVisor on Windows.
- `workloads-podman-without-fsgsbase`: Podman on CPUs without FSGSBASE (✔ done · successful). The same acceptance in rewrite mode, which older CPUs and this development VM need because they cannot set the %fs base from user mode.
  - Rewrite Podman: all 10 steps 7 of 8, then 8 of 8 (runs 46016231319, 46020575644) (2026-11-27)
- `workloads-tty-through-windows-client`: Interactive TTY through the Windows client (✔ fixed). The Windows podman client says "The input device is not a TTY" inside the ConPTY test driver, so the interactive step cannot type into the container.
- `workloads-volume-lost-on-restart`: Volume data lost across engine restart (✔ fixed). In 2 of 5 complete native runs, the named volume written before the engine restart is empty afterwards (step 9).
- `net-linux-nat-seccomp`: User-space NAT on rootless Linux (✔ fixed). With --network=windows-nat on Linux the engine starts and answers through the published port, but the sandbox dies from seccomp (SIGSYS) at the first podman pull; the syscall is not identified yet.
- `ops-podman-on-the-dev-vm`: Podman on the development VM (✔ done · successful). Podman has passed in rewrite-fxsave mode only on CI runners that force it; on the development VM (no FSGSBASE, XSAVE or AVX) only runsc bundles ran, because the engine opens a network listener.
- `platform-shared-veneers-fill`: Shared veneer area fills up (✔ fixed). Shared veneers (where a syscall returns into) are allocated per site address and never freed; after about 500 dynamic execs at new addresses in one sandbox the 224 KiB area is full and those sites fall back to the slow debugger path.
- `platform-text-cache-pie`: Patched-text cache for PIE programs (✔ fixed). The patched-text cache is keyed by address, so PIE and dynamically linked programs loaded at random addresses miss it; the 4 to 6 times fork+exec gain was measured with static busybox.
- `platform-windows-engine-memory`: Engine memory on Windows (✔ fixed). The 1.4 GB the Podman engine took at start on Windows was free Go heap left by decoding program text for patching; the engine now takes 0.2 to 0.5 GB at start and about 0.45 GB idle.
- `research-linux-rootless-podman`: Podman on Linux without root (✔ done · successful). This branch's runsc runs an unmodified Podman engine as an ordinary Linux user without Docker or root; all 10 strict steps pass through the user-space NAT.
- `sentry-epoll-timeout-overshoot`: Rare long epoll timeout overshoot (✔ fixed). A 30 ms timer signal meant to interrupt epoll_wait took 212 ms once in about 12 leg runs (rewrite-fxsave); the clocks test now retries, so CI would hide a repeat.
- `sentry-host-io-under-locks`: Host writes that block for seconds (✔ fixed). A WriteFile to the debug log blocked for seconds on CI runners, mostly at the first boot; any other host I/O done while holding a Sentry lock would stall the guest the same way.
- `sentry-sh-wait-status-flake`: Flaky shell wait status test (✔ fixed). The sentry-guests case sh_wait_status sometimes gets 2 instead of 143 from wait on a killed background job (native and rewrite-fxsave).
- `workloads-podman-client-on-pipe`: Podman client over the named pipe (✔ fixed). The stock Windows podman client connects over a unix socket path without a drive letter, so the zip only works from drive C:; the docker CLI uses the named pipe.
- `workloads-portable-bundle`: One download with Podman inside (✔ done · unrated). lhns/podman-portable ships one binary per OS with runsc, the Podman engine image, the Podman client and a docker name for it; v0.5.0 (on runsc v0.3.0) for Windows and Linux.
- `net-stale-dnat-after-restart`: Published port dies after restart (✔ fixed). After `podman restart`, Windows could no longer reach a published port, because gVisor's nftables did not report nat rules back and netavark left the old container's forwarding rule in place.
- `ops-app-speed-table`: Speed table for five applications (✔ done · successful). Five real applications through the Podman engine: on Windows postgres is 10 to 13 times slower than native Linux for reads and 34 to 38 times for commits (fsync is the cost), node and python start 8 to 22 times slower, redis 3.6 to 3.9 times; javac hangs in native mode and java dies in rewrite mode.
- `ops-perf-baseline-table`: Speed table against Linux and native (✔ done · unrated). Through a Podman engine on one runner pair, fork+exec on Windows takes 8 to 17 times as long as native Linux, 20k small files 21 to 24 times, an image pull 3.6 to 3.9 times and a small apt build 3.2 to 4.0 times, with the CPU loop as fast; cross-runner ratios are rough.
- `ops-stage2-first-measure`: First speed measurement against Linux (✔ done · successful). First speed numbers against gVisor on Linux: reads and async commits are faster than runsc on Windows, durable commits are not (22 %), and Java is 10 to 100 times slower.
- `platform-avx512-default-check`: Is AVX-512 still hidden (✔ fixed). AVX-512 is not hidden from guests: the guest's own CPUID shows it on CPUs that have it and zmm and mask state survives syscalls and signals in native and rewrite modes; the stale WINSTUB_KEEP_AVX512 variable is removed.
- `platform-jvm-stack-walk-crash`: The JVM crashes walking thread stacks (✔ fixed). The JVM keeps data next to its compiled code in memory that is writable and executable; the platform patched that data as code, so Java crashed. That memory now runs unpatched and Java gives the same output as on Linux in every mode.
- `platform-scan-patches-elf-data`: The text scan patches data in ELF code segments (✔ fixed). Files from old toolchains keep string tables and read-only data in their code segment; the platform patched those bytes as code, so Java died with "undefined symbol: freastrcmp", and data with syscall patterns was changed even in native mode.
- `platform-windows-fs-no-window-sites`: %fs sites without a patch window (✔ fixed). In rewrite mode Fedora's Python ran 85,624 thread-local reads through the debugger on its first start (8.9 s), because its TLSDESC code leaves no room to patch them; jumps through specially placed slots and windows that end in a branch bring that start to 0.3-0.5 s more than /bin/true, against 0.23 s natively.
- `platform-windows-streaming-text-decode`: Decode text without a full list (✔ done · successful). Patching now finds syscall and %fs sites in one pass over a program's code, keeping only the sites and a bitmap of jump targets instead of a list of every instruction; it makes the same patch decisions on the engine's real binaries.
- `workloads-slow-cold-pull`: Slow first image pull (✔ fixed). A cold pull on the development VM took about 6 minutes because the engine store re-checked every path on the host on every use; with the store trusting its cache it takes 71 s instead of 370 s.
- `ops-stage2-thresholds`: Speed limits fixed (✔ done · unrated). The owner fixed the speed limits: pgbench reads and async commits at least 50 % (native) or 33 % (rewrite) of Linux gVisor, one fsync at most 2x a Windows flush, Java at most 10x and postgres start at most 3x Linux gVisor.
- `platform-fxsave-postgres-start`: Slow postgres start with fxsave (✔ fixed). fxsave starts postgres as fast as rewrite. A bug could end the watch of the host folder when a Sentry thread exited, making starts take 13 to 24 s until a restart; it is fixed. Steady starts are within 3 times Linux gVisor, but the first runs after an image pull are not.
- `platform-java-fix-decided`: Java fix and tripwire decided (✔ done · unrated). The owner chose: first a 64 KiB copy window for writable and executable memory, then ADR 0031 (one writable and executable view, no flips); the raw-syscall tripwire is turned on in releases; and data must survive both a container and an engine restart.
- `platform-java-within-10x`: Java within ten times Linux (✔ done · very-successful). java -version, javac, jshell and a threaded program must each take at most 10 times as long as under Linux runsc, in all three modes (owner, 2026-11-30). They took up to 114 times; with the JIT's memory mapped writable and executable at once they take 1.5 to 4.3 times.
- `platform-tripwire-in-releases`: Raw-syscall tripwire in releases (✔ done · successful). Turn on, in released builds, the check that ends a container when code in writable and executable memory makes a system call directly to Windows, instead of letting it run.
- `platform-wx-single-view`: One writable executable view (✔ done · very-successful). Map memory the guest wants writable and executable as one view that is both, so the JIT never causes a switch between a writable and an executable copy.
- `platform-wx-window-64k`: Smaller copy window for JIT code (✔ done · superseded). Copy 64 KiB instead of 1 MiB when writable and executable memory is run, so the copy rarely holds the code being written; measured to bring the rewrite modes under 10 times Linux for Java.

</details>
<!-- END GENERATED: done-by-month -->

## Tracks

<!-- BEGIN GENERATED: tracks -->
Each track has its own page with its tree, node table and per-node details.

- [runsc - runsc](roadmap/tracks/runsc.md): 11 nodes (11 done)
- [platform - platform](roadmap/tracks/platform.md): 133 nodes (102 done, 1 in progress, 16 next, 1 blocked, 11 parked, 2 abandoned)
- [sentry - sentry](roadmap/tracks/sentry.md): 52 nodes (33 done, 3 in progress, 13 next, 1 blocked, 2 parked)
- [fs - files](roadmap/tracks/fs.md): 42 nodes (40 done, 1 parked, 1 abandoned)
- [net - network](roadmap/tracks/net.md): 21 nodes (11 done, 8 next, 2 blocked)
- [workloads - workloads](roadmap/tracks/workloads.md): 28 nodes (26 done, 1 next, 1 parked)
- [research - research](roadmap/tracks/research.md): 9 nodes (3 done, 6 abandoned)
- [ops - operations](roadmap/tracks/ops.md): 43 nodes (41 done, 2 next)
<!-- END GENERATED: tracks -->
