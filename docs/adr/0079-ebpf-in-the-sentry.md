# 0079. eBPF in the Sentry: verifier, interpreter, maps, bpffs and the hooks Android uses

- Status: Proposed (draft for the owner; milestone 4 of ADR 0077; not built before acceptance)
- Date: 2026-12-26
- Builds on: ADR 0077 (owner decision of 2026-12-26: real eBPF, not a no-op), ADR 0078

## Context
- **Census.** Workflow `binder-census`, job `ebpf` (commit marker `[ebpf-census]`), runs 51980214607, 51981417654, 51981988845 and 51983941223. Each run boots redroid 15 (BP1A.250505.005.D1, userdebug, tethering module 352090000) natively on an ubuntu-24.04 runner whose kernel reports 7.0. Sources of the numbers:
  - bpftrace on `bpf(2)`, `perf_event_open`, `PERF_EVENT_IOC_SET_BPF` and `SO_ATTACH_*`;
  - bpftool 7.8.1 on the host and inside the container, for pinned paths;
  - a static scan of every BPF ELF object in the image (`test/binder-census/ebpf/analyze.py`). Helper names come from the runner's uapi `bpf.h`, section types from the Android 15 loaders' tables, context field names from clang record layouts of the uapi structs. Nothing is written from memory.
  - an earlier full strace of the boot (run 51879571043).
- **Loader path.** init starts `netbpfload` (tethering APEX). netbpfload:
  - writes `/proc/sys/kernel/unprivileged_bpf_disabled` (0);
  - opens `net.core.bpf_jit_enable` and `bpf_jit_kallsyms`. Both give ENOENT in a non-init netns and it continues;
  - creates the bpffs subdirectories (mode 01777);
  - loads `/apex/com.android.tethering/etc/bpf/**`;
  - tries to exec `uprobestatsbpfload` (ENOENT), then execs the platform `bpfloader` for `/system/etc/bpf/**` and `/vendor/etc/bpf/**`;
  - re-execs itself with `done`, which sets `bpf.progs_loaded=1`.
- **Load rules.** Both loaders choose programs and maps by `uname` (`min_kver`/`max_kver`) and by loader version. netbpfload also filters by build type and architecture. An object with a `critical` section fails the loader if any non-optional program in it fails; otherwise the failure is only logged.
  - Critical: `netd.o`, `clatd.o`, `dscpPolicy.o`, `offload@mainline.o`, `test@mainline.o`, `bpfRingbufProg.o`, `filterPowerSupplyEvents.o` (healthd).
  - android15-release's NetBpfLoad.cpp returns 1 on a failed `bpf_jit_enable` open. This image's netbpfload does not, so the image is the reference, not that source.
  - Requirements on the kernel: at least 4.19 (warnings below 4.19.236 and for non-LTS versions); 64-bit; BPF_OBJ_PIN and OBJ_GET; rename (RENAME_NOREPLACE), chmod and chown inside bpffs; BPF_PROG_QUERY.
  - No BPF_LINK, no BTF_LOAD (`btf_fd` is 0 everywhere even though every object carries `.BTF`), no CO-RE (`.BTF.ext` absent), no kfuncs.
  - A selection model of these rules, applied to the image's ELF objects, predicts the runner's 61 pins exactly. The two programs it predicts but that are not pinned are explained: `uprobe_update_device_idle_temp_allowlist` fails with EACCES natively (verifier log: "invalid … context access off=248 size=8", beyond x86-64 `pt_regs`; optional), and `fuse/media` is skipped because the Android-kernel-only `/sys/fs/fuse/bpf_prog_type_fuse` is absent.
- **What Android loads** (runner kernel; identical for every reported version from 5.15 up):
  - **62 load attempts, 61 programs pinned, plus 1 rejection that Linux also makes.** ADR 0077's "63 programs, 15 attaches" counted runc's two CGROUP_DEVICE loads and its device attach, all on the docker scope; Android loads no CGROUP_DEVICE program.

    | type | n | runs at runtime natively | attach |
    |---|---|---|---|
    | CGROUP_SKB | 2 | yes (accounting, firewall) | netd: INET_INGRESS, INET_EGRESS |
    | CGROUP_SOCK | 2 | yes | INET_SOCK_CREATE, INET_SOCK_RELEASE |
    | CGROUP_SOCK_ADDR | 8 | yes | INET4/6_BIND, INET4/6_CONNECT, UDP4/6_SENDMSG, UDP4/6_RECVMSG |
    | CGROUP_SOCKOPT | 2 | yes (2,762 getsockopt runs) | GETSOCKOPT, SETSOCKOPT |
    | SOCKET_FILTER | 11 | 1: healthd's uevent filter (SO_ATTACH_BPF on NETLINK_KOBJECT_UEVENT) and the 4 xt_bpf programs in netd's iptables rules | 5 memevents test, 1 ringbuf test |
    | SCHED_CLS | 12 | no (no tc filter at boot) | clat, DSCP, tethering offload |
    | SCHED_ACT | 1 | no | |
    | XDP | 4 | no | tethering (2-instruction stubs) |
    | TRACEPOINT | 11 | no events fired | 5 perf events: lmkd on vmscan/mm_vmscan_{direct_reclaim_begin,direct_reclaim_end,kswapd_wake,kswapd_sleep}; system_server (AMS) on oom/mark_victim |
    | KPROBE (uprobe) | 8 (+1 rejected) | no | none at boot |

  - **The 14 cgroup attaches**: netd, flags 0, on the container's cgroup2 root, one per attach type (14 types).
  - **Maps: 63 created, 62 pinned.** HASH 29, ARRAY 16 (with netbpfload's unpinned self-test array), RINGBUF 10, PERCPU_ARRAY 4, PERCPU_HASH 3, DEVMAP_HASH 1.
    - Every `map_flags` is 0 and there is no map-in-map.
    - Key sizes 4 to 48, values up to 256, max_entries up to 10,000.
    - 8.5 MB of memlock in all. Ringbufs are 4 KiB, except `packet_trace_ringbuf` at 32 KiB.
  - **123 pins** in total: 61 programs, 62 maps.
- **bpf(2) commands used by Android:**

  | command | calls |
  |---|---|
  | MAP_CREATE | 63 |
  | MAP_LOOKUP_ELEM | 157 to 174 |
  | MAP_UPDATE_ELEM | 228 to 241 |
  | MAP_DELETE_ELEM | 87 to 98 |
  | MAP_GET_NEXT_KEY | 267 to 295 |
  | PROG_LOAD | 62 |
  | OBJ_PIN | 123 |
  | OBJ_GET | 83 to 90 |
  | PROG_ATTACH | 14 |
  | OBJ_GET_INFO_BY_FD | 566 to 574 |
  | PROG_QUERY | 14 to 15 |

  - OBJ_GET uses BPF_F_RDONLY (45) and BPF_F_WRONLY (1).
  - Not used: DETACH, TEST_RUN, *_GET_NEXT_ID, *_GET_FD_BY_ID, BTF, LINK and batch commands.
- **Helpers (by id, from the ELF objects, union over the loaded programs): 23.**
  - map_lookup_elem 1, map_update_elem 2, map_delete_elem 3, ktime_get_ns 5, get_smp_processor_id 8
  - skb_store_bytes 9, l3_csum_replace 10, l4_csum_replace 11
  - get_current_pid_tgid 14, get_current_uid_gid 15
  - redirect 23, skb_change_proto 31, skb_pull_data 39, csum_update 40, skb_change_head 43
  - probe_read_str 45, get_socket_cookie 46, get_socket_uid 47, skb_adjust_room 50, skb_load_bytes_relative 68
  - ktime_get_boot_ns 125, ringbuf_reserve 131, ringbuf_submit 132
  - The rejected uprobe adds probe_read_user and probe_read_user_str; `fuse/media` adds trace_printk. Neither loads, natively or here.
  - The 4.19 to 5.4 variants use no helper outside this set.
- **Program features.**
  - Largest program: 873 ELF instructions (sched_switch), 1,059 after rewriting. The most verifier work is 1,526 processed instructions (`cgroupskb/ingress/stats$trace`).
  - Bounded loops in two critical programs: `schedcls/set_dscp_ether` and healthd's `skfilter/power_supply`.
  - Direct packet access in 12 programs (all SCHED_CLS).
  - LD_ABS in 8 instructions (healthd's netlink filter).
  - Atomic add only (32-bit 31, 64-bit 51), on map values. No fetch or cmpxchg.
  - No bpf-to-bpf calls, tail calls, kfuncs or JMP32.
- **Context fields** (ELF scan):
  - `__sk_buff` reads data, data_end, ifindex, len, mark, pkt_type, protocol;
  - `bpf_sock_addr` reads user_port and protocol;
  - `bpf_sockopt` writes optlen (always 0: "use the kernel's own reply");
  - `bpf_sock` and `xdp_md` are passed to helpers only;
  - tracepoint records and `pt_regs` are read at raw offsets (formats recorded per tracepoint).
- **Tolerance (negative control, leg `noperf`).** With `perf_event_open` failing with ENODEV (as in the Sentry today, enforced by seccomp), boot completes and lmkd keeps running. lmkd logs "memevent failed to attach … No such device" and drops to its PSI path, and AMS's oom event attach fails silently.
- **xt_bpf.** netd puts four SOCKET_FILTER programs in iptables with `-m bpf --object-pinned`:
  - `bw_raw_PREROUTING` and `bw_mangle_POSTROUTING`: per-interface accounting;
  - `bw_penalty_box` (REJECT) and `bw_happy_box` (RETURN): data saver's per-app deny and allow lists.
  - On a runner without legacy iptables none of this exists. With legacy iptables, xt_bpf and REJECT loaded (run 51983941223), the rules are installed, and after boot the accounting matches count 52/64 IPv4 and 11/24 IPv6 packets. Only netd's quota2 alert rule fails (an Android-only module).
  - So xt_bpf is part of what natively runs. The earlier "unreachable" reading (run 51981988845) was wrong: there, REJECT was not loaded.
- **Native expectations, for the gates.**
  - `dumpsys netstats` shows per-uid rx/tx counters (uids 0, 1000, 1020, 1051, 1073).
  - `dumpsys connectivity trafficcontroller` dumps the maps: owner rules (BACKGROUND_MATCH, HAPPY_BOX_MATCH), the uid permission map, and `sDataSaverEnabledMap: true` after `cmd netpolicy set restrict-background true`.
  - Natively, system_server restarts once about 35 s after boot (a tethering crash in UsbService) and again after data saver was toggled; that is redroid, not eBPF.
- **The Sentry today** (origin/adr-binder):
  - `bpf(2)` handles PROG_LOAD, QUERY and ATTACH for CGROUP_DEVICE only. The programs are stored on cgroup2 nodes, never checked and never run. Every other command is EINVAL.
  - No eBPF verifier or interpreter. `pkg/bpf` is classic BPF for seccomp only.
  - No maps, and no bpffs (`mount -t bpf` is ENODEV).
  - `perf_event_open` is ENODEV. There is no tracefs.
  - `SO_ATTACH_FILTER` and `SO_ATTACH_BPF` are accepted and ignored on netstack sockets. On netlink, SO_ATTACH_FILTER sets a flag that is never used.
  - netstack packets carry `Owner`, the creating task, which gives its live fsuid. The owner is set only on locally generated packets and never for raw sockets. There is no socket cookie.
  - iptables hook sites check `it.modified` under an RLock. nftables checks an atomic flag.
  - `uname` reports `4.19.0-gvisor`.
  - `/proc/sys/kernel/unprivileged_bpf_disabled` is absent.

## Decision
- **Scope is the census.** It covers the 10 program types above, the 6 map types, the 23 helpers and the 11 commands. Attach covers the 14 cgroup attach types, SO_ATTACH_BPF (and SO_DETACH_BPF) on sockets, and the iptables `bpf` match (xt_bpf).
  - Also in scope, because the programs are useless without them: `getsockopt(SO_COOKIE)`, which returns the same lazily assigned cookie (netd's socket tagging keys `cookie_tag_map` by it), and `statfs` on bpffs returning BPF_FS_MAGIC.
  - netlink SOCK_DIAG, which netd uses to destroy sockets when firewall rules change, is ADR 0077 milestone 4's netlink item, not this ADR. Until it lands, existing sockets of a newly blocked uid are not reset, but their packets are still dropped by the cgroup programs.
  - All 62 loads must give the native result: 61 accepted, and the uprobe rejected with EACCES.
  - Anything else fails as Linux fails for something unsupported:
    - unknown command: EINVAL;
    - unknown program or map type: EINVAL;
    - a helper not in the set: EINVAL from the verifier, logged as "unknown func";
    - a context field without a runtime accessor: EACCES, with the field named in the log.
  - CGROUP_DEVICE keeps today's behaviour (store-only, never run). Android does not use it; runc's device program in the census is the host's. The owner listed it among the hooks, so it is an Open item.
- **Opt-in.** `--ebpf` (default off). podman-portable's `android` engine option sets it next to `--binder`.
  - Without the flag, behaviour is exactly today's.
  - With it, the `bpf` filesystem type is registered and the commands above are handled.
  - Why opt-in although it is a general Linux feature: it runs guest-supplied code inside the Sentry, and none of the default workloads need it.
- **Kernel version reported to Android (owner question, see Open).**
  - The scope above is the union over every version Android distinguishes, so the implementation does not depend on the answer.
  - The census compares at 5.15 and later (63 programs). At the Sentry's 4.19.0, Android would load 42: no ringbufs, no sockopt and no sock-release programs.
- **Who may call bpf(2).** As `__sys_bpf`:
  - Capabilities are checked against the sandbox's root user namespace, as Linux checks `capable()` against init_user_ns. Root in a user namespace the guest created does not count.
  - As `kernel/bpf/syscall.c` at a79543c1: the sysctl gates only MAP_CREATE and PROG_LOAD (CAP_BPF needed when it is non-zero). Every other command depends on having the fd or bpffs access plus its own capability check (for example CAP_SYS_ADMIN for the ID commands). That is how system_server (uid 1000) uses pinned maps. BPF tokens are out of scope.
- **Verifier.** A Go port of `kernel/bpf/verifier.c`'s logic, limited to what these programs need. Same accept/reject and the same errno as Linux for every census program and for the ported test cases.
  - **Kept:**
    - `check_cfg`: reachability; back-edges allowed for privileged loads (bounded loops);
    - `do_check` with `bpf_reg_state` (type, offset, `tnum` var_off, s64/u64/s32/u32 bounds, id) and `reg_bounds_sync`;
    - scalar ALU tracking (`adjust_scalar_min_max_vals`) and the pointer arithmetic rules (`adjust_ptr_min_max_vals`);
    - stack slot tracking (spill, misc, zero; 512 bytes);
    - map-value, context and packet access checks: `check_mem_access`, `check_packet_access` with `find_good_pkt_pointers` on data/data_end comparisons;
    - null-check propagation for `*_OR_NULL` returns;
    - reference tracking for `ringbuf_reserve`/`submit` (a reservation must be released on every path);
    - helper prototypes with argument and return types;
    - LD_ABS/LD_IND rules; 32/64-bit atomic add on map values;
    - state pruning (`is_state_visited`, liveness, precision marking) and loop detection;
    - the 1M processed-instruction limit (BPF_COMPLEXITY_LIMIT_INSNS) and the state-count limit;
    - the `*_is_valid_access` tables for the ten program types. The KPROBE context is `pt_regs` of the guest architecture (168 bytes on x86-64), which is why the census uprobe reading offset 248 is rejected with EACCES, as natively.
  - **Left out:**
    - bpf-to-bpf calls, tail calls, kfuncs, BTF and CO-RE: a pseudo call or kfunc call is rejected (EINVAL) instead of verified;
    - spin locks, timers, kptrs, dynptrs, iterators, arenas;
    - the unprivileged verifier mode: pointer-leak rules and the Spectre v1/v4 sanitation patches. PROG_LOAD requires CAP_BPF or CAP_SYS_ADMIN (plus CAP_NET_ADMIN or CAP_PERFMON per type, as Linux). Unprivileged SOCKET_FILTER and CGROUP_SKB loads are EPERM even when the sysctl is 0. No Android user exists, and the mode exists to resist speculation and kernel-pointer leaks, which have different stakes in an interpreter;
    - JIT-related rewrites.
  - **Rewrites** that Linux does at load (`convert_ctx_access`, map fd to map pointer, inlining) become annotations on the decoded program: a context field id, or a map reference. They are not rewritten instructions.
  - **Log.** Android always passes `log_level=1` with a 1 MiB buffer. On success the Sentry writes Linux's summary line ("processed N insns (limit 1000000) …"). On failure it writes a Linux-style message for the failing check, not byte-identical. If the buffer is too small, ENOSPC.
- **Safety: the interpreter does not trust the verifier for memory safety.**
  - The verifier decides what loads, as Linux does. It also guarantees termination and type correctness. Memory safety additionally rests on the interpreter, because a verifier port is the part most likely to have bugs, and Linux's own verifier has a long CVE history.
  - **Pointers** in the interpreter are (region, offset) pairs: tags beside the 11 registers, and one per 8-byte stack slot for spills. A partial overwrite clears a slot's tag, and only an exact 8-byte fill restores a pointer. The stack is zeroed per run. The regions are stack, context, packet, map value, ringbuf record and map key/value scratch. Every load and store is checked against its region's bounds and permission. A pointer turned into a scalar (where the privileged verifier allows it) becomes a synthetic address with no relation to Sentry memory.
  - **Helpers** check their arguments again at run time.
  - **Legal ends are not defects.** An out-of-bounds LD_ABS/LD_IND ends the run with return 0, as Linux does. A SOCKET_FILTER result trims the packet to that length (`sk_filter_trim_cap`).
  - **Run budget.** Each run has an instruction budget (1M executed instructions). A run that exceeds it, or fails a check the verifier should have excluded, is aborted. The hook then takes the program's deny verdict, warns once and counts a defect metric.
  - **Cost:** one tag compare and one bounds compare per memory instruction, a few nanoseconds. The 500-instruction accounting program then costs on the order of a microsecond per packet, and only in sandboxes that attach it. A JIT is not planned (it would need generated machine code in the Sentry on Windows); revisit only if the appspeed gate or an Android benchmark says so.
- **Interpreter.**
  - A pre-decoded instruction slice with operand fields and verifier annotations, run by a switch loop. It follows `___bpf_prog_run` in `kernel/bpf/core.c`.
  - Map values and ringbuf records are backed by 8-byte-aligned memory, so atomic adds use `sync/atomic`.
  - Context reads and writes go through per-type accessors chosen at verification time, never through raw structs.
- **Maps.**
  - **HASH and PERCPU_HASH:** sharded buckets with per-bucket mutexes. Lookups by programs take no lock beyond the bucket for the walk. A deleted element's value stays valid while a program holds it (the GC stands in for RCU).
    - Overwriting updates are made in place, as Linux does for preallocated maps.
    - Value bytes are copied with word-sized atomics, so a racing atomic add from a program is not a Go data race. Torn multi-word values are allowed, as on Linux.
  - **ARRAY and PERCPU_ARRAY:** preallocated.
  - **DEVMAP_HASH:** key to ifindex, BPF_F_RDONLY_PROG set by the kernel and reported in `map_flags`, as `dev_map_init_map` does (Android's loader expects it there). Only userspace updates it; tethering only.
  - **Per-CPU semantics:**
    - The guest's possible-CPU count sizes per-CPU values, and userspace sees `ncpu × round_up(value, 8)` bytes.
    - That count is the one the Sentry reports in `/sys/devices/system/cpu/possible`, because libbpf_android sizes per-CPU buffers from it.
    - A program run takes a free virtual-CPU token from a pool of that size (one CAS to take, one to return), so concurrent runs normally use different slots, which is Linux's guarantee (no preemption on a CPU while a program runs).
    - Taking a token never blocks. When all are taken, which can happen because more goroutines than vCPUs may be running, the run shares a slot. A non-atomic read-modify-write on a per-CPU value can then lose an update. That is a documented deviation that is counted in a metric.
    - `bpf_get_smp_processor_id` returns the slot.
  - **RINGBUF** follows `kernel/bpf/ringbuf.c`:
    - Layout: consumer page (guest read-write), producer page and data pages (read-only), with the data mapped twice back to back for wraparound.
    - Backed by memory-file pages: a Mappable whose `Translate` maps both data windows to the same file range. This is the io_uring and vDSO pattern.
    - Reserve and commit set the busy and discard bits as Linux does, under a per-ring mutex.
    - The Mappable's maximum permissions are read-only for the producer and data pages, so neither mprotect nor `/proc/pid/mem` nor `process_vm_writev` can make them writable.
    - The kernel side never re-reads lengths or flags from shared memory to make a decision, and treats `consumer_pos` as hostile (the `new_prod - cons > mask` check).
    - The map fd is pollable (EPOLLIN when a record is committed). The wakeup is deferred, as Linux's irq_work: an atomic pending flag plus a notifier goroutine. A commit inside a hook, under netstack locks, therefore never calls into epoll.
  - **Memory accounting.**
    - Map memory is charged to the sandbox's memory usage. Ringbufs live in the memory file; other maps are counted explicitly.
    - Maps are bounded by a per-sandbox eBPF memory cap (default 64 MiB; the census needs 8.5 MB). Above it MAP_CREATE fails with ENOMEM, as under a memcg limit.
    - Value size, key size and max_entries are limited as in Linux.
- **bpffs and object lifetime.**
  - `pkg/sentry/fsimpl/bpffs`: one instance per mount, as on Linux. It supports mkdir/rmdir, unlink, rename (RENAME_NOREPLACE, across directories of the same instance), chmod, chown, stat, readdir and the sticky bit.
  - BPF_OBJ_PIN creates an inode that holds a reference to the object. BPF_OBJ_GET checks the inode's permission against `file_flags` and returns an fd with the matching access: an update through a RDONLY map fd is EPERM. Opening a pin with `open(2)` fails as on Linux.
  - Programs and maps are refcounted. References come from fds, pins, cgroup attachments, socket filters, and programs that use a map. The last reference frees the object and releases its memory charge.
  - IDs come from a per-sandbox allocator. OBJ_GET_INFO_BY_FD fills `bpf_map_info` and `bpf_prog_info`: type, id, sizes, flags, name, tag, map_ids, run counts when stats are on. JIT fields are 0, consistent with no `bpf_jit_enable`.
- **Hooks.** At each site: if no program of that attach type is attached anywhere in the sandbox, skip (one atomic load, the counter non-zero only while one is attached).
  - **Effective program arrays** follow `kernel/bpf/cgroup.c` (flags 0, ALLOW_OVERRIDE, ALLOW_MULTI):
    - inherited when a cgroup is created (`cgroup_bpf_inherit`);
    - recomputed for every descendant on attach (`update_effective_progs`);
    - released with the cgroup;
    - published per cgroup and attach type as an atomic pointer.
  - Android moves apps into `uid_X/pid_Y` cgroups created after netd attaches at the root, so the inheritance is what makes app traffic visible.
  - A socket holds a reference to its cgroup from creation.
  - Attach targets are cgroups the caller can name. In a multi-container sandbox, netd's "root" should be its own container's cgroup-namespace root. Whether the Sentry's cgroup2 gives each container a separate subtree is unchecked (see Open). The memory cap and IDs are per sandbox.
  - **Locking.** Hooks run under netstack endpoint locks. Socket BPF state (uid, cookie, cgroup) is read with atomics only, `fchown` updates the uid atomically, and helpers never call back into netstack.
  - **Socket BPF state.** Each inet socket gets, at creation:
    - its cgroup2: the creator's; accepted sockets inherit the listener's, as `sk_cgrp_data` does;
    - its owner uid: the creator's fsuid; `fchown` on the socket fd updates it, as `sockfs_setattr` updates `sk_uid`;
    - a lazily assigned non-zero cookie: one global atomic counter, as `sock_gen_cookie`.
    - Locally generated packets point to it. `bpf_get_socket_uid` returns the owner uid, or overflowuid 65534 without a full socket, which Android maps to root. `bpf_get_socket_cookie` returns the cookie, or 0 without a socket. This replaces the task-based `Owner` for BPF purposes; iptables' owner match keeps its own semantics.
  - **CGROUP_SKB ingress:** at socket delivery in the transport endpoint (Linux: `sk_filter_trim_cap` on the receiving socket), before TCP state processing; verdict 0 drops the packet.
  - **CGROUP_SKB egress:** after netfilter POSTROUTING in IPv4/IPv6 `writePacket` (Linux: `ip_finish_output`), for packets with a full socket; a drop gives the error Linux gives the sender.
  - **Packet view.** The `__sk_buff` view is built on demand: len, protocol, ifindex, mark (SO_MARK and iptables MARK as netstack carries them; netd's fwmarks depend on it, so each is a parity case), pkt_type from the PacketBuffer; data/data_end over the linear head, made contiguous only for programs whose verification shows direct packet access; `skb_load_bytes_relative` reads from the network or mac header offset.
  - **CGROUP_SOCK:** at inet socket creation (deny gives EPERM from `socket(2)`) and at release.
  - **CGROUP_SOCK_ADDR:** in bind, connect, and UDP sendmsg/recvmsg with an address. The context fields are read-write as Linux (user_ip4/6, user_port and the rest).
  - **CGROUP_SOCKOPT:** around setsockopt and getsockopt, following `__cgroup_bpf_run_filter_{set,get}sockopt`. The optval buffer (up to PAGE_SIZE) is copied in only when the verified program accesses optval; `optlen = 0` means "use the original", which is all Android does.
  - **SOCKET_FILTER:** SO_ATTACH_BPF and SO_DETACH_BPF on netlink sockets (healthd's uevent filter, LD_ABS over the message), and on netstack sockets at the same delivery point as Linux's `sk_filter`.
  - **Not attached** (loads only; every program still verifies, and each helper has its prototype):
    - **tc and XDP** (SCHED_CLS, SCHED_ACT, XDP). Natively nothing attaches them at boot; they serve clat (IPv6-only networks), DSCP policies and tethering, none of which a container uses today. Netlink tc filters with a BPF program fail as on a kernel without cls_bpf.
    - **Tracepoints and uprobes.** `perf_event_open` stays ENODEV; there is no tracefs. The negative control shows Android tolerates it. The Sentry has no reclaim, kswapd or OOM victim marking, so the five tracepoints would never fire.
    - Helpers reachable only from these types (skb_store_bytes, l3/l4_csum_replace, csum_update, redirect, skb_change_proto/head, skb_pull_data, skb_adjust_room, probe_read_str) have verifier prototypes and no run-time body: a call aborts the run as a defect. They are implemented with their hook if one is ever needed.
  - **xt_bpf:** a `bpf` match (revision 1; modes pinned path and fd, as `net/netfilter/xt_bpf.c`) in the Sentry's iptables (`pkg/sentry/socket/netfilter` and the netstack matcher). It runs the SOCKET_FILTER program over the packet, and non-zero means match. On egress (mangle POSTROUTING) the packet has its socket, so `get_socket_uid` works; at raw PREROUTING it has none, as on Linux. iptables' existing no-rules fast path covers the no-cost rule.
    - Depends on the Sentry's iptables supporting netd's tables and chains (raw, mangle POSTROUTING, MARK, policy, REJECT). Whatever it lacks is a separate netfilter gap, found by milestone 4's comparison.
- **sysctl.** `/proc/sys/kernel/unprivileged_bpf_disabled` with Linux semantics: per sandbox, default 2 (as BPF_UNPRIV_DEFAULT_OFF kernels; changeable, so netbpfload's write of 0 succeeds), writable with CAP_SYS_ADMIN, and 1 is sticky. `net.core.bpf_jit_*` stays absent, as in any non-init netns.
- **Performance budget.**
  - No cost for containers without programs. Without `--ebpf` the hook sites are not reached past the atomic check, and with `--ebpf` and nothing attached each site costs one atomic load.
  - Measured costs are defects.
  - Merge gate: windows-profile appspeed at 0 FAIL for every merge of this work.
  - With programs: per-hook micro-benchmarks in the Go tests, and the redroid boot time under runsc compared with and without `--ebpf`, recorded, not gated, until a target is set from data.
- **Security.**
  - Programs only see their own sandbox: the hook sites, maps, cgroups and sockets are all per Sentry.
  - DoS bounds:
    - verification capped at Linux's limits (1M processed instructions; the state limit), plus the memory used for states, charged and capped;
    - per-run instruction budget;
    - map memory under the per-sandbox cap;
    - program size as Linux: 4096 instructions unprivileged (moot here), 1M privileged;
    - the number of programs and maps bounded by the memory cap and the fd limit.
  - The interpreter's checked accesses keep a verifier bug from becoming Sentry memory corruption (see Safety).
  - Fuzz targets: the verifier against the interpreter (accepted programs never trip a run-time check), and the ELF-free instruction decoder.
- **Provenance.** Each Go file names the kernel file(s) and version it follows. Kernel a79543c1 (the commit ADR 0077 ports from) unless a file says otherwise.

  | Go | follows |
  |---|---|
  | `pkg/ebpf/verifier/*.go` | `kernel/bpf/verifier.c`, `include/linux/bpf_verifier.h` |
  | `pkg/ebpf/tnum.go` | `kernel/bpf/tnum.c` |
  | `pkg/ebpf/interp.go` | `kernel/bpf/core.c` (`___bpf_prog_run`) |
  | `pkg/ebpf/maps/{hash,array,devmap,ringbuf}.go` | `kernel/bpf/{hashtab,arraymap,devmap,ringbuf}.c` |
  | `pkg/ebpf/helpers/*.go` | `kernel/bpf/helpers.c`, `net/core/filter.c`, `kernel/trace/bpf_trace.c` |
  | `pkg/ebpf/ctx/*.go` | `net/core/filter.c` (`*_is_valid_access`), `kernel/trace/bpf_trace.c` |
  | `pkg/sentry/syscalls/linux/sys_ebpf.go` | `kernel/bpf/syscall.c` |
  | `pkg/sentry/fsimpl/bpffs` | `kernel/bpf/inode.c` |
  | cgroup attach, effective arrays, run | `kernel/bpf/cgroup.c` |
  | iptables `bpf` match | `net/netfilter/xt_bpf.c` |

  The kernel code is GPL-2.0 and this tree is Apache-2.0; the owner checks licences separately (not a merge gate).

## Plan (milestones and gates)
1. **Objects.** bpf(2) commands, the six map types (ringbuf mmap and epoll included), bpffs and pins, IDs and info, the sysctl.
   - Gate: parity cases natively and under runsc: map semantics, errno and limits; pin, get, rename, chmod and access modes; ringbuf layout, wraparound and poll; `OBJ_GET_INFO` fields. Go unit tests.
2. **Verifier and interpreter.**
   - Gates:
     - the kernel's verifier selftests give Linux's verdict (`tools/testing/selftests/bpf/progs/verifier_*.c` with their `__success`/`__failure` annotations, built with clang in CI). The list of ported files is fixed in the repo before the verifier is written, by feature (the Kept list), not by result. Reject cases at least match accept cases in number, since rejection is the safety boundary. `__msg` text is not compared because the logs are not byte-identical; the verdict and errno are;
     - a census loader case loads every program of the image's ELF objects, natively and under runsc, with equal accept/reject and errno (61 and 1);
     - the verifier-against-interpreter fuzz target runs in CI.
3. **Hooks and socket state.**
   - Gate: one parity case per hook (attach a counting or denying program, observe the effect natively and under runsc), including:
     - a child cgroup created after the attach;
     - get_socket_uid after `fchown`;
     - SO_COOKIE equal to `bpf_get_socket_cookie`;
     - ingress drop for TCP and UDP, and the egress errno;
     - the mark;
     - an iptables `-m bpf --object-pinned` rule that matches and one that does not;
     - spill/fill of pointers in the interpreter fuzz target.
4. **Android.** redroid 15 under tree runsc with `--binder --ebpf`.
   - netbpfload and bpfloader exit as natively (`bpf.progs_loaded=1`), with the same 61 program and 62 map pins: names, types, and mode, uid and gid of every pin. OBJ_GET with RDONLY as uid 1000 behaves as natively.
   - Accounting: N bytes generated from a known app uid appear for that uid in `dumpsys netstats` within a tolerance that covers GSO segmentation differences. Bytes tagged with TrafficStats appear under their tag.
   - Firewall: an owner-chain rule (for example a uid in a restricted chain) drops that uid's traffic and only that uid's. A uid without INTERNET permission gets EPERM from `socket(2)`.
   - iptables: netd's `-m bpf` rules are installed and their packet counters move, as natively. The native job loads legacy iptables, xt_bpf and REJECT.
   - Data saver: the map toggles. A uid put in the penalty box (or a background uid with data saver on a metered network, if one can be simulated natively) is rejected, and an allowlisted uid is not. Compared natively and under runsc.
   - Compared with the native job's output.
5. **Windows modes**, as in ADR 0077 milestone 6.
- **Size.** Large.
  - Verifier: about 9,000 to 12,000 lines (verifier.c is about 25,000; less than half is in scope).
  - Everything else: interpreter 1,000; maps and ringbuf 3,000; helpers and context tables 2,500; syscalls, bpffs and IDs 2,500; hooks, socket state and xt_bpf 1,800.
  - Tests: 8,000 to 10,000, including the ported selftests.
  - Total about 20,000 lines plus tests, the largest single item of milestone 4.

## Alternatives considered
- **No-op stubs** (load succeeds, nothing runs): rejected by the owner. Accounting, data saver and the firewall would silently not work.
- **A Linux-hosted helper process running real eBPF**: none exists on the Windows engine, and the Linux engine would diverge from Windows.
- **Verifier-only safety with unchecked memory access** (pointers as raw addresses): faster, but one verifier bug becomes Sentry memory corruption. Rejected for the checked interpreter.
- **A JIT now**: generated code in the Sentry on Windows, a far larger audit surface, and no measured need.
- **Wrapping an existing userspace eBPF VM** (for example a Go or C port of ubpf/rbpf): none carries Linux's verifier semantics, which decide whether Android's loads succeed. CGO is off.

## Consequences
- Android's netd, system_server and healthd get working per-app traffic accounting, the per-app firewall (owner rules, INTERNET permission) and data saver (the map and the xt_bpf penalty and happy boxes), with the same programs as natively. Behind `--ebpf`; default engines are unchanged.
- Guest-supplied code runs in the Sentry: a new attack surface, bounded by the checked interpreter, budgets and caps, and fuzzed.
- tc, XDP, tracepoint and uprobe programs load but cannot attach, as on a kernel without those hooks. Each becomes its own small follow-up when a consumer appears: clat on IPv6-only networks, tethering, lmkd's memevents.
- New CI: `[ebpf-census]` stays as the native reference, and the census loader case and hook parity cases join linux-parity.

## Open (for the owner when accepting)
- **Kernel version reported to Android sandboxes.** 4.19.0-gvisor (today) gives 42 programs. That is a smaller surface, but it differs from the native control and is below Android 15's 4.19.236 floor (a logged warning, not fatal). Reporting an LTS such as 6.6.0 (a runsc flag, default unchanged) gives the census's 63.
  - The version changes more than BPF: lmkd, fuse, io_uring use and cgroup choices may differ too. Whatever is chosen, ADR 0077/0078's gates are rerun with it.
  - Recommendation: 6.6.0, so the native and runsc runs load the same programs.
- **tc/XDP and tracepoints:** accept "load, not attach" as above, or ask for clsact/cls_bpf, or for tracefs with the five tracepoints (perf events that never fire).
- **Unprivileged loads:** EPERM regardless of the sysctl (proposed), or the unprivileged verifier mode.
- **CGROUP_DEVICE:** stays store-only (proposed: neither Android nor the census needs it), or becomes real enforcement of device access by the same verifier and interpreter. That would affect nested container runtimes in the sandbox.
- **Multi-container sandboxes:** confirm that each container's cgroup-namespace root is a separate cgroup2 subtree in the Sentry; otherwise refuse `--ebpf` with more than one container.
- **The memory cap default** (64 MiB) and whether it should follow the container memory limit.
- **Uncertain until built:**
  - how much of verifier.c's pruning and precision code is needed for the two looping programs to verify within the limit;
  - whether netstack's TCP path can drop at delivery without side effects on its state machine (the ingress hook placement);
  - whether healthd's netlink filter ever sees a uevent in the Sentry.
