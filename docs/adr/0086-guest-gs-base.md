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

## Decision (owner, 2026-12-29)
- Now: option 1b. The platform rewrites every `%gs` site in file-backed guest code (ELF and AOT .oat/.odex), in
  native and rewrite mode alike, and ART runs with JIT off.
  - Loads, stores and arithmetic forms: veneers from the `%fs` machinery (ADR 0020/0025/0026) with the 0x65 prefix;
    the guest's %gs base lives in a per-thread slot beside TebFS; ARCH_SET_GS (UserModifiedGS) writes that slot and
    ARCH_GET_GS reads it.
  - `call *%gs:off` (8 bytes): rewritten in place as a 1-byte nop then `call *abs32` (7 bytes) through a slot in the
    low 2 GiB holding a shared per-offset trampoline, so the return PC is the original next instruction (ART's stack
    maps) and the return stack stays balanced.
  - Sites without a window and sites the decoder cannot read: an int3 at the site, run by the debugger (safe: it
    traps); counted per site, so hot ones show.
  - No silent misses: a %gs instruction in memory the platform does not rewrite (shared or writable-executable
    memory, ADR 0059) is not allowed to run unnoticed; the platform counts and logs such pages (a %gs scan when they
    become executable) so a guest that generates %gs code is visible.
  - JIT off through podman-portable's Android option: it bind-mounts read-only an edited copy of the image's
    /system/build.prop (dalvik.vm.usejit=false, dalvik.vm.usejitprofiles=false; the owner approves this override of
    an Android setting with this decision). Documented in podman-portable's limits.
- Later: option 3 as an optional fast path where the Windows Hypervisor Platform is available (roadmap node
  platform-hypervisor-backend); it needs an administrator to enable WHP once, so it never replaces 1b.

## Build plan (starts after the v0.11.1 winstub fix lands in windows)
1. Guest tests first (windows-sentry-guests / windows-android parity cases, passing natively in linux-parity):
   ARCH_SET_GS/GET_GS round trip; `%gs:` loads, stores, cmp and `call *%gs:off` from C (inline asm) across a context
   switch, a signal and a fork; a return-PC check for the call form; one form with no window (int3 fallback).
2. winstub: the scanner and planner learn 0x65 (shared code with %fs, one more segment); the in-place call form and
   its trampolines; the int3 fallback; the per-thread slot; text-cache generation bump. Native and rewrite modes.
3. Budgets: veneer area and slots sized from the per-process numbers above (system_server 644,435 sites), shared
   veneers for the boot image (same address in every zygote child).
4. podman-portable: the build.prop override in the Android option (a separate change in that repo, with its limits
   line); the windows-android-probe passes it the same way.
5. Gate: windows-android-probe in native and rewrite: zygote past Thread::InitCpu, system_server up, M5's gate
   (boot_completed, am start Settings, screencap); cost against the Linux engine recorded.

## Implementation notes (2026-12-31)
- TebGS is TlsSlots[5] (0x14A8): slots 3 and 4 belong to the tripwire callback (android-m6-gsrewrite). Address-size
  prefixed forms (`65 67 ..`, e.g. ART's Thread::InitCpu self check `mov %gs:(%eax),%r14`) need the 32-bit sum
  before the segment base, without touching the flags: their veneer saves a second register in TebSave2 =
  TlsSlots[6] (0x14B0), loads the base into it and adds it with `lea`. The stub's TLS check covers slots 1..6.
  Before this, the debugger path parsed 0x67 as the opcode and ran another instruction: zygote aborted at the self
  check (boot probes 52741449258, 52794429874; fix android-m6-gsaddr32, red 52797131918).
- The vDSO is mapped with its ELF text data (its .dynstr bytes decoded as %gs instructions otherwise).
- %gs sites in lazy anonymous text are left as they are and counted (ADR 0053's rule), not rewritten.

### 2027-01-01: oat method starts from the oat file (android-m6-oat)
- Why: ART's oat code is a chain of [zero padding][4-byte OatQuickMethodHeader][16-aligned code]. A linear decode
  takes padding and header for instructions that swallow a method's first instructions, and a %gs load there was
  missed (zygote SIGSEGV at boot.oat InetAddressHolder.init+19, windows-android-probe 53086426760). A boundary
  heuristic after jumps broke ordinary programs (non-PIE 53090683453) and was dropped.
- The boundaries come from the oat file (elfdata.OatGaps, AOSP android-15.0.0_r36, oat version 254). It walks the
  chain through each method's CodeInfo (the code size), and the chain must close exactly at oatlastword+4. The
  padding and headers, and the 0xff padding between the primary boot oat's seven trampolines, become text-data
  ranges: decoding restarts at each code start and those bytes are never patched. They are added after the ELF data
  ranges, which refuse to overlap an executable section. The planner's claims use binary search (O(log n) a site).
- Fallback: all or nothing. Any failed check (magic, version list, ISA, executable_offset, trampolines, alignment,
  zero padding, a CodeInfo, the closure) leaves the whole file as code, as before, counted as `elfdata: oat
  rejected, <reason>`. An unknown oat version is left as code. Reads are capped at 32 MiB a file.
- Evidence: probe 53095570833 closed on all 36 oat files of redroid 15.0.0_64only-250627 (~98k methods, gaps ~3%
  of .text). Boot 53098861452 parsed oat files 1,548 times and rejected none. Zygote got past
  InetAddressHolder.init, and resync events fell from 20 to 6. Gate apps (53098869564) map no oat; their %gs
  counts equal the resyncGS-only run 53083998392. STUBSTART is unchanged (3.2-4.4 ms, 53098864023).
- Cost: a piece's ranges are converted once and memoized in the file's TextData (immutable, first writer wins).
  Every address space shares them, so the per-AS copy is 0. The first build held 152.9 MB of memos over a 10-minute
  crash-looping boot (53098861452): ~33 oat re-parses per zygote start, because the text-data cache (256 files)
  was smaller than the ~330 files a zygote maps, and each memo's text-cache key copied its lists. Cut in the same
  batch: the key is fixed-size (counts plus SHA-256), and the cache is bounded by bytes held (64 MiB, about 32 B per
  range, nil results 256 B; pkg/sentry/mm/costlru). After (53172396590): 9 oat parses in 10 minutes, 138 ms in all
  (~15 ms each, once per file identity), memos 0.4 MB held.
- The boot.oat trampolines T1 and T2 lie in the first 48 bytes of the text piece, so they still go to the debugger
  as "start of a range" (516 sites in the boot). They stay that way unless they show up hot.

## Amendment (accepted by the owner 2027-01-01): bytes outside executable sections are data, never patched
- Since the build of this ADR (windows 783eaee5b), every %gs look-alike in executable mappings was rewritten or,
  with no window, overwritten with ud2, in both modes. Most are data: 0x65 ('e') followed by bytes that decode as a
  memory operand.
- Measured, %gs sites written with ud2 (all data, none ever executed):
  - merge-gate apps (windows-profile 52978894668 / 53010906262): 943 of 1,116 sites: 900 in the vDSO's
    non-allocated .strtab, 42 in .got page tails (libxtables, libzstd), 1 in bash's .data.rel.ro; 0 in postgres,
    pgbench, python, node, java. Debugger executions of %gs sites: 0.
  - non-PIE programs (windows-sentry-guests 52978898786 / 53010911521, native + rewrite): claude 2 in .text right
    after an unconditional jmp (`ff 24 c6 [65 00 00]`, `eb b1 [65 01 00]`), python 9 (BOLT bytes outside any
    section, .data.rel.ro, .eh_frame_hdr), opencode the vDSO strings; %gs debugger executions: 0.
  - Android boot (52979035868): 18,053 per boot: 16,524 vDSO-like strings ("ec\0", "e.c", "en", `65 00 00`),
    105 in .eh_frame, 1,352 in files the probe could not name (probably oat code); executions 0, but ART died
    early in every zygote (call to address 0, under investigation): this M is provisional.
  - red test: test/parity/gs_data_bytes.c, batch 1's variants (a non-allocated section and the next segment's page
    tail in the last page of the r-x segment of a small mapped ELF): on android-m6-gsdata-red 3dfd2041e (windows
    4c1b7721c) windows-android 53087087677 fails exactly these two, on all three legs; linux-parity 53087087956 passes
    natively. Data inside an executable section (an FDE-covered string table after a jump, claude's shape) also fails
    there; it is the residual and stays with the follow-up.
- Decision (batch 1, 2027-01-01): for a mapped ELF with usable section headers, every byte outside its allocated
  executable sections (SHF_EXECINSTR) is data: no %gs (or %fs, or syscall) look-alike there is rewritten or trapped.
  That covers all data sites measured outside Android-only files: the vDSO's .symtab/.strtab, .got page tails,
  .data.rel.ro, .eh_frame(_hdr), bytes in no section. Files without section headers, and everything inside
  executable sections, are planned as before (ADR 0086: a %gs site there is never left as it is).
- Consequence, the residual in plain words: data inside an executable section that looks like a %gs instruction is
  still overwritten (ud2 or a window jump), in both modes. Measured: merge-gate apps 0 such sites (all 943 were
  outside executable sections); claude 2 in .text right after a jump (never executed, not known to be read);
  python 0; opencode 1.19.6 2 in .text (jump-table bytes after a jmp, claude's shape; ud2, 0 executions; 53079845290); Android 1,352 sites in files the probe could not
  name (probably oat code), plus 5 real %gs loads in libart that the scan misparses (4 listed offsets after a jump, 1 more at a reached place) (`67 f0 | 65 48 8b .. 25 d8 ..`:
  ud2 lands over the previous instruction and the load itself reads the TEB; node platform-gs-prefix-misparse).
  Node platform-gs-data-patched stays open for this residual; a follow-up reworks the rules inside executable
  sections (valid encodings, reach after unconditional jumps) with evidence. A first attempt at those rules left real
  register-form %gs code (gs_addr32, gs_nowindow failed in ci 53018861681) and was withdrawn.
- M (left sites that execute): batch 1 leaves only bytes outside executable sections; none executed in the gate apps
  or the non-PIE programs (0 of 943 and 0 respectively); Android provisional (ART dies early, call to address 0).
