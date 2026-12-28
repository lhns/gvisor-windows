# 0081. userfaultfd and MREMAP_DONTUNMAP in the Sentry, for ART's CMC garbage collector

- Status: Accepted (owner, 2026-12-28: option (a), both kernel legs get userfaultfd and MREMAP_DONTUNMAP regardless of --kernel-release)
- Date: 2026-12-28
- Relates to: ADR 0077 (milestone 5: an app starts; boot and app-start cost)

## Context
- Android 15's ART picks its GC at runtime start (art/runtime/gc/collector/mark_compact.cc, android15-release):
  CMC (concurrent mark-compact, no read barriers) if `ro.dalvik.vm.enable_uffd_gc` (true in redroid 15) and the
  kernel supports userfaultfd: mremap(MREMAP_MAYMOVE|MREMAP_DONTUNMAP) works (or uname >= 5.13), and
  userfaultfd(O_CLOEXEC|UFFD_USER_MODE_ONLY) + UFFDIO_API reports UFFD_FEATURE_SIGBUS. Otherwise CC (read barriers).
- The system boot image (/system/framework/boot.art) is compiled for CMC. Under CC it is rejected ("read barrier
  state mismatch"), so zygote, system_server, every app and dex2oat run imageless (framework classes loaded from dex).
- Under tree runsc: userfaultfd is ENOSYS (43 calls at the 6.6.0 leg) and Mremap rejects MREMAP_DONTUNMAP with EINVAL
  (22 calls at 4.19.0), so every Java process runs CC + imageless (probe 52176508572). Natively: CMC + boot image.
- Measured cost, natively (probe-only A/B 52180466347: same unprivileged all-caps container, arm cc adds a seccomp
  rule answering userfaultfd with ENOSYS exactly as the Sentry does): first boot 8.9 s -> 15.2 s (+6.3 s), second boot
  8.2 s -> 11.6 s (+3.5 s), `am start` Settings about 300 ms -> 450 ms. Under runsc the boot gap to native is about
  14-17 s (notrace probe 52173543187: about 26 s / 23 s vs 9.3 s): this is its largest single attributable cause.
  M5's gate passes without it (am start ok, 813-1367 ms vs 246-303 ms native).
- What ART uses (SIGBUS mode, the minimum it accepts): UFFDIO_API (features), UFFDIO_REGISTER with MODE_MISSING on
  private anonymous ranges, UFFDIO_COPY, UFFDIO_ZEROPAGE, UFFDIO_WAKE, UFFDIO_UNREGISTER, mremap DONTUNMAP to move the
  from-space; a missing-page fault in a registered range raises SIGBUS (BUS_ADRERR) in the faulting thread, whose
  handler fills the page with UFFDIO_COPY/ZEROPAGE. With UFFD_FEATURE_MINOR_SHMEM + MISSING_SHMEM it also uses minor
  faults on shmem (optional: ART checks the features and does without).

## Options
1. **Implement userfaultfd (SIGBUS mode subset) and MREMAP_DONTUNMAP in pkg/sentry/mm** (Linux 6.6 fs/userfaultfd.c,
   mm/userfaultfd.c, mm/mremap.c as the reference): a uffd file (anon inode), UFFDIO_API advertising only what is
   implemented (SIGBUS; MISSING_SHMEM/MINOR_SHMEM later if ever), REGISTER/UNREGISTER (MODE_MISSING on anonymous
   private and shared vmas; other modes EINVAL as for an unsupported feature), COPY/ZEROPAGE (atomic fill of a
   missing page, EEXIST if present), WAKE (no-op in SIGBUS mode), read()/poll of fault events for non-SIGBUS
   registrations only if needed later (EINVAL at API time otherwise, as Linux does for unknown features);
   /dev/userfaultfd and vm.unprivileged_userfaultfd with Linux's permission rules (UFFD_USER_MODE_ONLY for
   unprivileged). Fault path: a registered vma never gets a pma by fault (no fault-around, no populate, no
   MAP_POPULATE/mlock/MADV_WILLNEED prefill) for missing pages: the app thread gets SIGBUS; Sentry-internal accesses
   (CopyIn/Out from syscalls) on such pages return EFAULT, as Linux does in SIGBUS mode. Cost for everyone else: one
   flag on the vma, read where the fault path already reads the vma; nothing on syscall entry or other faults.
   Size: medium (fault-path changes in mm are delicate; fork/mremap/munmap/madvise(DONTNEED) interactions with
   registered ranges, uffd fd lifetime). Windows engine: same mm code; no platform change expected.
2. **Keep ENOSYS** and accept CC + imageless: Linux behaviour of an older kernel, functional, costs above.
3. **Give ART a CC boot image** (let odrefresh compile one to /data, make odsign trust it): changes Android's own
   trust path (fs-verity, keystore) and Android behaviour, not Linux parity. Rejected.

## Decision (proposed)
Option 1, built after M5's gate as a performance milestone item, test-first with parity cases on the native
control (registration, SIGBUS delivery with si_addr, COPY/ZEROPAGE semantics and errnos, DONTUNMAP move semantics,
fork with registered ranges, unprivileged rules), then the android-probe must show "Using CollectorTypeCMC" and
boot.art accepted, with boot and am start times reported.

Open for the owner: the 4.19.0 leg. A real 4.19 kernel has userfaultfd with SIGBUS but no MREMAP_DONTUNMAP (5.7),
so ART uses CC there. The Sentry does not gate syscall features on --kernel-release today. Choice: (a) features
independent of the reported release (both legs get CMC; simplest, the gVisor convention), or (b) refuse
MREMAP_DONTUNMAP when the reported release is < 5.7 (the 4.19.0 leg stays CC like a real 4.19 kernel). Proposed: (a).

## Consequences
- Java processes use the system boot image and CMC as on a current kernel: boot and app start approach native.
- mm gains a userfaultfd state on vmas; future mm changes must respect registered ranges (documented in mm).
- Checkpoint: uffd fds are refused at checkpoint time until saved state is designed (as --binder and --ebpf are).

## Implementation notes (2026-12-28, within the decision; main coordinator agreed)
- UFFDIO_API advertises only UFFD_FEATURE_SIGBUS. API with features=0 succeeds (ART's feature probe requires it);
  REGISTER on a context without SIGBUS fails with EINVAL, since the blocking event mode is not implemented.
- MISSING registration only on private anonymous vmas for now (Linux 6.6 also allows shmem; ART's SIGBUS copy mode
  does not use it). Shmem registration fails with EINVAL.
- Affects every container: MADV_NOHUGEPAGE is a vma flag, and private anonymous memory in such a vma is allocated
  page-exact instead of in hugepage-aligned chunks. ART touches the page after the range it is about to register;
  the chunked allocation would fill pages that must stay missing with zeros. Own parity case; merge speed gate.
- Affects every container: a SIGBUS from a fault (uffd, or a file mapping past EOF) carries si_code BUS_ADRERR as
  on Linux (it kept the SIGSEGV code before). ART's handler checks it. Own parity case; merge speed gate.
- Without MADV_NOHUGEPAGE a first touch still fills the hugepage-aligned neighbourhood within the vma, as a Linux
  kernel with transparent hugepages "always" does; a page there registered later is then present, not missing.
  Users that need exact missing pages (ART) madvise NOHUGEPAGE, so the parity cases do too.
- An anonymous mmap of at most 2 MiB is still populated at mmap time (gVisor's eager path) while the process holds
  no userfaultfd; a page there registered later (after a uffd is created) is then present, not missing. While any
  uffd context of the mm is alive, mmap populates nothing, as on Linux. Cost for others: one atomic load per
  small anonymous mmap.
- Linux 6.6 behaviour kept where the brief guessed otherwise (native control): REGISTER does not reject holes (it
  needs one vma in the range), UNREGISTER clears any context's registration, COPY/ZEROPAGE need a registered
  destination of any context (find_dst_vma).
