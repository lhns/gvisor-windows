# 0085. The guest ranges ART and ASAN need stay free of the platform's reserved holes

- Status: Accepted (owner, 2026-12-29; building waits for the v0.11.1 winstub fix; full podman-portable checks before any pin, it changes every Windows container)
- Date: 2026-12-29
- Changes: the addresses of winstub's reserved guest holes (ADR 0025/0026 veneer areas, the Windows loader window,
  the stub's first PEB/TEB/stack block of ADR 0035/0050). Relates to ADR 0077 milestone 6.

## Context
- winstub maps sealed "[winstub-reserved]" ranges into every guest address space (aspace_windows.go reserveHoles):
  - VeneersShared2 [0x3FC00000, 0x40000000) and FSBig [0x40000000, 0x42000000) (shared and big `%fs` veneers, pinned
    slots at 0x41CCxxxx, ADR 0026): below 2 GiB so that `jmp *abs32` reaches them, within rel32 of low code.
  - [0x7FFE0000, 0x80240000): KUSER_SHARED_DATA and a per-process page below 0x7FFEC000 (fixed by Windows), plus the
    2 MiB block at 0x80000000 where the kernel puts the first PEB, TEB and stack of a stub created with the low range
    reserved, and 256 KiB for a low-box stub's stack.
  - WinWindow [0x2_0000_0000, +64 MiB): a free window for Windows' own loader in the otherwise reserved stub.
- Two Android users of the address space fail on them (windows-android-probe 52357687786, native leg, strace with mmap;
  Linux control 52310011687 has neither failure):
  - ART's CC heap: `mmap(0x6000000, 0x40040000, RW, PRIVATE|ANON)` (1 GiB + 256 KiB region space, low 4 GiB for
    compressed references) gets 0x6f1a31863000 because [0x3FC00000, 0x42000000) lies inside the hint's range
    [0x6000000, 0x46040000); ART unmaps it and retries with MAP_32BIT, which cannot hold it (the window is
    [0x40000000, 0x80000000), 1 GiB, as Linux's MAP32_BASE/MAX), ENOMEM, zygote aborts "No region space mem map".
    With ART's CMC collector (media-net, probe 52355100940) zygote gets past the heap; low-4GiB reservations of the
    same kind remain (CC on older images, the JIT code cache, other runtimes with 32-bit heaps).
  - ASAN (x86_64 shadow offset 0x7fff8000): the HAL android.hardware.bluetooth@1.1-service.sim is an ASAN build and
    aborts at start, "Shadow memory range interleaves with an existing memory mapping" (50 tombstones in 20 min),
    because the hole at 0x80000000 and WinWindow lie inside [0x7fff8000, 0x10007fff8000).

## Decision
1. Veneer areas below the ranges ART uses: VeneersShared2 + FSBig (36 MiB) move from [0x3FC00000, 0x42000000) to
   [0x1000000, 0x3400000) (FSBig [0x1000000, 0x3000000), VeneersShared2 [0x3000000, 0x3400000)); pinned slots move
   to 0x02CCxxxx, which keeps ADR 0026's byte pattern (bytes 1 and 2 of the slot address), abs32 and rel32 reach.
   Before the change, confirm on the Linux control that Android maps nothing in [0x1000000, 0x3400000) (zygote,
   system_server and app /proc/pid/maps) and that a non-PIE guest's 0x400000 image plus its brk still fit below.
2. WinWindow moves above the ASAN shadow: to 0x1100_0000_0000 (above 0x10007fff8000, below CtlBase
   0x6FFF_8000_0000); check that Windows' loader still finds it at once (the 200 ms search it was added for).
3. The stub's first PEB/TEB/stack block leaves [0x7fff8000, 0x10007fff8000): the creation-time reserve (ADR 0035,
   0050) also covers [0x80000000, 0x1100_0000_0000) so the kernel places that block at WinWindow's new base, and the
   hole becomes [0x7FFE0000, 0x7FFF0000) (KUSER_SHARED_DATA and its neighbour page, below ASAN's 0x7fff8000).
   If a stub kind cannot be created that way, its guests keep today's hole and ASAN fails there (counted).
- Patched-text cache entries hold absolute slot and veneer addresses: the change is a new cache generation (ADR 0067
  empties the folder), nothing else.
## Consequences
- ART's low-4GiB hint and ASAN's fixed shadow work as on Linux; the platform keeps 36 MiB in the low 64 MiB and
  KUSER's 64 KiB.
- Tests (first, failing today, passing natively in linux-parity): a windows-sentry-guests case that `mmap(0x6000000,
  0x40040000)` returns its hint, and one that /proc/self/maps has no mapping in [0x7fff8000, 0x10007fff8000);
  windows-android-probe: no "No region space mem map" (CC image) and no ASAN shadow abort.
- Risk: the low 64 MiB is where lld places non-PIE programs (0x200000-0x400000, ADR 0035's LowGuest) and their brk;
  a non-PIE program with a large brk now meets FSBig at 0x1000000 instead of 0x3FC00000. Measure with the existing
  non-PIE cases before deciding (alternative placement: just below 0x7FFE0000, if Android's boot image range allows).

## Amendment (2026-12-29, owner): placement by intersection, CC and part 3 out of scope
- Part 1's [0x1000000, 0x3400000) is withdrawn: it overlaps non-PIE programs with their brk (lld links Claude Code,
  417 MB, and opencode at 0x200000; python-build-standalone at 0x1ff000) and ART CMC's moving space
  [0x2000000, 0x22000000).
- Constraints as intervals in the low 2 GiB: non-PIE images + brk from 0x1ff000 up; winstub's PIE load window
  [0x10000000, 0x20000000) + image (arch.PIELoadBase); CMC [0x2000000, 0x22000000); ART's CC hint
  [0x6000000, 0x46040000); MAP_32BIT [0x40000000, 0x80000000) (capacity only); Android's measured envelope below
  2 GiB (probe-lowmap 52603895604, Linux native, 3 boots): boot image and zygote/non-moving spaces
  [0x6FE3B000, 0x77AE5000), nothing in [0x7DBE0000, 0x7FFE0000); KUSER_SHARED_DATA and the PEB block
  [0x7FFE0000, 0x80240000); abs32 below 0x80000000; ADR 0026's pinned rows need a 0x..CC0000 block at the top.
- Decision: VeneersShared2 [0x7DBE0000, 0x7DFE0000), FSBig [0x7DFE0000, 0x7FFE0000), pinned slots
  [0x7FCC0000, 0x7FFE0000) (9,760 instead of 9,824). Reach: rel32 from 0x200000 and from the PIE window, abs32 from
  everywhere. MAP_32BIT keeps [0x40000000, 0x7DBE0000) (today [0x42000000, 0x7FFE0000)). Part 2 (WinWindow at
  0x1100_0000_0000) stays.
- ART's CC collector is out of scope (owner): redroid 15 runs CMC (ADR 0081). On Windows the CC hint fails anyway
  because PIE executables (app_process64) load at 0x10000000-0x20000000; the PIE load base does not move. CC for
  old or custom images is an open roadmap node (platform-art-cc-windows).
- Part 3 is dropped (btcrash 52586273497: Android boots and passes the M5 gate with the ASAN bluetooth sim HAL
  crash-looping); the PEB block at 0x80000000 stays inside ASAN's shadow, so ASAN builds still fail there.
- The planned red case `mmap(0x6000000, 0x40040000)` is wrong on Linux too (kernel 7.0 randomises brk up to ~1 GiB,
  0x0c32c000 seen: the hint is not free natively, probe-lowmap job hint). The red case is the moved hole instead.

## Amendment (2026-12-30, owner via main): part 2 dropped, part 1 only
- Moving WinWindow to 0x1100_0000_0000 widened the stub's creation-time reserve to ~17 TiB: a new address space cost
  ~22 ms (windows-platform 52632187348, android-m6-layout 39d660071) instead of ~4.5-5.4 ms (52628057167, the
  gsrewrite head; part 1 alone, WinWindow back at 0x2_0000_0000: ~4.7-5.3 ms, 52634723402), as ADR 0043 measured for
  reserves of that size. That is a 4-5x stub-start cost on every Windows container.
- Part 2 gains nothing without part 3: the PEB block at 0x80000000 keeps ASAN's shadow range taken. WinWindow stays
  at 0x2_0000_0000; ASAN builds keep failing on the Windows engine (the redroid BT sim HAL; Android boots without it).
- Built: part 1 only (veneers at [0x7DBE0000, 0x7FFE0000), android-m6-layout).
