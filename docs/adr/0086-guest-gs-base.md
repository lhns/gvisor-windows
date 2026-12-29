# 0086. The guest's %gs base on the Windows engine

- Status: Accepted (owner, 2026-12-29: the spike first, then the choice per mode)
- Date: 2026-12-29
- Relates to: ADR 0004 (FSGSBASE), ADR 0020 (rewrite `%fs` accesses), ADR 0059 (lazy anonymous text), ADR 0077
  milestone 6; ADR 0084/0085 (the other two Android gaps of the Windows engine)

## Context
- ART on x86_64 keeps the current `art::Thread*` in the %gs base: Thread::InitCpu sets it with
  arch_prctl(ARCH_SET_GS) and checks `%gs:self_offset == this`. Every runtime fast path and all compiled managed code
  (AOT boot image, odex, JIT) read thread state through %gs (suspend checks, allocation, exception and card-table
  slots).
- winstub runs guests with %gs = the stub thread's Windows TEB: the trampoline and veneers use `%gs:` slots
  (TebSave, TebFS, ADR 0020/0058), and `UserModifiedGS` returns EPERM. With ART's CMC collector (media-net probe
  52355100940, native leg) zygote64 aborts: "thread_x86_64.cc:67 Check failed: self_check == this (self_check=0x0)",
  then hangs in its abort path; system_server never starts. The Linux engine has no such limit.
- Static count over redroid 15 (probe-gs-count 52422934465: 1,333 unique x86_64 ELFs): one ELF has %gs sites,
  apex/com.android.art/lib64/libart.so, 1,558 sites (721 loads, 583 stores, 246 cmp/test/arithmetic, 8 other; top
  offsets 0xd8 686, 0xa8 575, 0x24 178 - Thread fields). AOT code (probe-gs-oat 52553113394, capstone over the 142
  .oat/.odex files; objdump printed none of them): 753,401 %gs instructions in 10.3 M decoded, about 73 per 1,000
  instructions; 520,233 of them `call *%gs:off` (ART's entrypoints through the Thread), 107,955 cmp/test/arith (suspend
  checks), 98,277 loads, 25,408 stores; the 17 boot-image .oat files alone 173,678 (boot-framework.oat 103,058,
  boot.oat 47,256), every Java process maps them; the largest odex service-wifi 172,072, services.odex 52,795. Top
  offsets 0x0, 0x4e8, 0x1d0, 0x90, 0x220 (Thread fields). JIT code is made at run time (out of static reach) and
  has the same density.
- How often: managed code checks a %gs slot at every method entry or loop back edge and allocation, so %gs accesses
  run at instruction-stream rates; the debugger path (about 50-130 us each) is not an option for them.

## Options
1. **Rewrite %gs sites like %fs sites, in both modes.** The scanner and planner of ADR 0020 learn the 0x65 prefix:
   a %gs instruction becomes a jump to a veneer that loads the guest's %gs base from a per-thread slot (beside
   TebFS) and performs the access; ARCH_SET_GS (UserModifiedGS) stores into that slot instead of failing. Covers
   ELF text (libart's 1,558), AOT code (oat/odex are ELF) and JIT code through the lazy anonymous-text path
   (ADR 0059). Cost: a veneer round trip per %gs access (several instructions, a far jump for code above 4 GiB) in
   ART's hottest paths, and scale: a Java process maps at least the boot image's 173,678 sites, system_server and
   apps several hundred thousand with their odex, against today's budgets (ADR 0026: 9,824 pinned slots and 28.75
   MiB of veneer area per address space; %fs sites are tens to low thousands per process) and patch time on every
   first map (about 40-120 us per 4 KiB page scanned, ADR 0075: 6.3 MB of boot-framework.oat text alone); JIT code is patched after ART writes it (W^X flips: dual-mapped JIT code cache, both views).
2. **Native mode: the guest gets the real %gs base.** The stub writes the guest's base with `wrgsbase` on every
   entry to the guest and restores the TEB on every exit; the trampoline, veneers and any stub code stop using `%gs:`
   for their own slots before the TEB is back (they would read per-thread storage another way). Needs Windows to keep
   a user-written GS base across context switches and kernel entries of that thread; if the kernel reloads GS from
   the TEB on a switch (as for a 64-bit process it may), the option fails. Rewrite mode (no FSGSBASE) still needs 1.
3. **A hypervisor platform** (WHP): the guest owns all segment state. Out of scope here (owner, ADR on a platform
   project).

## Proposal
- First a spike (CI only, windows-latest with FSGSBASE, tools/windows/gsspike, never in the engine): one Windows
  thread runs a tight loop that writes a sentinel with `wrgsbase`, reads it with `rdgsbase` after (a) a yield
  (SwitchToThread / NtYieldExecution), (b) a page fault, (c) a sleep and migration across CPUs, (d) a debug event
  round trip (a second thread as debugger, as the stub runs), counting how often the value survives; plus the same in
  a process under the stub's job and AppContainer token. Outcome decides whether option 2 is possible at all.
- Then decide: option 2 for native mode if the spike passes (cheapest at run time, no per-site work). Option 1 at
  ART's scale (hundreds of thousands of sites per process, JIT included) needs its own sizing before it is a plan:
  veneer memory, slot budget and first-map patch time per process; if it does not fit, Android in rewrite mode
  needs option 3 (owner). Both need a guest test first: a windows-sentry-guests case that sets
  ARCH_SET_GS, reads `%gs:` from C (inline asm), from a JIT-like buffer it writes and executes, and across a fork and
  a signal; it passes natively on Linux.
- Measure the cost on an ART workload before choosing defaults: am start and boot time in the windows-android-probe
  with each option.

## Consequences
- Without one of these, no Java process runs on the Windows engine (zygote aborts at Thread::InitCpu).
- Option 1 adds a second segment to the rewrite machinery (scanner, planner, veneers, cache records) and puts
  veneers on ART's hottest paths; option 2 touches the trampoline's entry and exit sequences, which every guest
  syscall and fault crosses.

## Spike result (2026-12-29, probe-gsspike 52563134048, windows-latest: AMD EPYC 9V74, Windows 10.0.26100, 4 CPUs)
A GS base written with `wrgsbase` is reset to the thread's TEB whenever the thread is switched out; it never takes
another value (as the runner user and as a standard user alike):

| event in the region | 1 thread survived | 4 threads survived |
|---|---|---|
| yield (NtYieldExecution) | 10,000 / 10,000 | 39,305-39,973 / 40,000 |
| demand-zero page fault | 9,999-10,000 / 10,000 | 39,958-39,970 / 40,000 |
| sleep 1-20 ms + CPU migration | 0 / 4,000 | 0 / 16,000 |
| first-chance ud2 handled by a debugger (as winstub) | 0 / 2,000 | 0 / 8,000 |
| 50 ms spin, timer interrupts only | 504-737 / 1,000 | 30-60 / 4,000 |

Every loss is "reset to the TEB". So guest code that runs long enough to be preempted, or that takes any debug
event, loses its %gs base at an arbitrary instruction: option 2 (the guest owns the real GS base in native mode)
is not possible. Choice: option 1 (rewrite %gs sites) for both modes, or option 3 (a hypervisor platform); option 1
needs its sizing first (per-process veneer memory and slots for the boot image's 173,678 sites, shared veneers for
code mapped at the same address in zygote's children, first-map patch time, JIT patching rate, and the veneer cost
on managed code), to be put to the owner with option 3.
- Unlike `%fs` in rewrite mode (base 0: a missed site faults and the debugger runs it, ADR 0076), a lost or unpatched
  `%gs` access reads the TEB, a valid mapped address: a missed site corrupts silently. Option 1 therefore has to
  cover every `%gs` site the guest runs, JIT code included, with no fallback kind; the sizing must show it does.

## Sizing of the options (2026-12-29; for the owner's choice)
Measured: probe-gs-size 52569468449 (dynamic) and 52570633238 (static), probe-gsbench 52571446242 and 52572042056
(windows-latest, AMD EPYC 7763), probe-jitab 52572513672 (Linux native, redroid 15, 3 rounds per arm).
- Sites: 754,860 in libart + 142 oat/odex; 98 (0.013%) get no window and 37 are not decoded (mostly data in oat
  .text; 4 real `67 f0 65 48 8b 04` in libart): they need a trapping fallback (int3 at the site, run by the debugger,
  50-130 us each; how often they run is not measured). Per process: zygote64 and apps 180,074 sites (9.3 MiB of
  veneers), system_server 644,435 (33.8 MiB, over today's 28.75 MiB area); all 330 boot files sit at the same
  address in every zygote child, so their veneers can be shared. First-map patch 0.10-0.31 s (zygote) and
  0.36-1.07 s (system_server), once per engine with the text cache.
- Veneer cost (ns per access, native -> veneer): load 0.11 -> 0.72, store 0.16 -> 0.67-0.87, suspend check 0.18 ->
  0.73; `call *%gs:off` 1.3-1.6 -> 7.1-10.1 with today's push-ret veneer (return stack unbalanced) but 2.0-3.0 with
  an in-place `nop; call *abs32` through a shared per-offset trampoline (return PC exact, as ART's stack maps need;
  a real call inside a veneer would leave a return PC outside any method and break ART's stack walks). ART's mix
  (69 call : 14 cmp : 13 load : 4 store, 13 other instructions per site): 4.0x with today's veneers, 1.49x with
  in-place calls (2.5x without filler). In-place calls also need no veneer bytes (a slot and one trampoline per
  distinct offset), which brings system_server well under the area.
- JIT: ART's JIT code lives in shared memfd views the platform never rewrites (system_server: 2,716 %gs sites in
  its JIT cache; Settings about 50 new sites per second at start); a missed %gs site reads the TEB silently.
- JIT off (dalvik.vm.usejit=false, usejitprofiles=false through a bind-mounted copy of /system/build.prop, getprop
  confirms): no %gs instruction in any executable non-file mapping of zygote64, system_server, Settings, Calendar
  (JIT caches empty; SwiftShader's JIT code has none). Native cost, medians: boot 12.1 -> 11.3 s, Settings cold
  259 -> 235 ms, second cold 395 -> 385 ms, warm 64 -> 63 ms, Calendar cold 431 -> 458 ms, warm 40 -> 41 ms.
  Long-running and newly installed apps without AOT code are not measured (they stay interpreted; nterp's 189 %gs
  sites and the 1,351 in art_quick_* trampolines are in libart, patchable).

Options for the owner:
- 1 (rewrite %gs sites, JIT on): not safe until JIT code can be patched (a new mechanism for shared executable
  memory, beyond ADR 0059); not proposed now.
- 1b (rewrite %gs sites in file-backed code, ART with JIT off): every executing %gs site is in patchable code.
  Cost: managed code about 1.5x slower with in-place call sites (4x with today's veneer form), ~9-11 MiB of veneers
  per process (shared for the boot image), 0.1-1.1 s first-map patching per engine, no measurable boot or app-start
  cost from JIT off. Needs from podman-portable: the Android engine bind-mounts an edited copy of the image's
  /system/build.prop (two properties) read-only into the container - a deliberate override of an Android setting,
  to be documented in limits. Works in native and rewrite mode alike.
- 3 (hypervisor platform, WHP): no per-site work and no guest-visible changes, but a new platform; the Windows
  Hypervisor Platform feature must be enabled once by an administrator (optional feature, reboot), which breaks the
  engine's no-admin install; and it is unavailable where nested virtualisation is (many cloud VMs and CI runners).
  Whether a standard user may create WHP partitions once it is enabled is to be checked.
