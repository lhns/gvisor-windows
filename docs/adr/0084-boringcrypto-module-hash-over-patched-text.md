# 0084. BoringCrypto's module hash is recomputed over the patched text

- Status: Accepted (owner, 2026-12-29: option B)
- Date: 2026-12-29
- Relates to: ADR 0020 (rewrite mode), ADR 0060 (ptrace over patched text), ADR 0066/0067 (patched-text cache),
  ADR 0069 (a text piece is the mapping), ADR 0077 (milestone 6: Android on the Windows engine); roadmap node
  platform-guest-reads-patched-code

## Context
- In rewrite mode (CPUs without FSGSBASE, the default on many VMs and the owner's PC) the platform patches every
  `%fs`-prefixed instruction of guest text in place. A process that reads its own code sees the patches.
- BoringSSL's FIPS module ("BoringCrypto", in every Android libcrypto.so) checks itself at load, in the library
  constructor of every process: it HMACs its module and aborts on a mismatch. Under rewrite mode redroid 15's second
  stage init aborts 1 s after start with "FIPS integrity test failed" (windows-android-probe 52354974714); the native
  leg passes that point. Android cannot start in rewrite mode.
- The scheme, read from redroid 15's /system/lib64/libcrypto.so and checked in CI (probe-fips-count 52358468815,
  probe-fips-uprobe 52359902678 and 52366140461):
  - HMAC-SHA256, key = 64 zero bytes (kHMACKey, itself inside the hashed rodata), message
    `le64(text_len) || text[BORINGSSL_bcm_text_start, _end) || le64(rodata_len) || rodata[BORINGSSL_bcm_rodata_start, _end)`.
  - The expected value (32 bytes) is a local constant in .rodata (vaddr 0x33080 in that build): in the read-only first
    PT_LOAD, outside both hashed ranges, not RELRO. No dynamic relocations land in the hashed ranges.
  - The four bound symbols and BORINGSSL_integrity_test are in .dynsym. 9 copies in the image (system, vendor and 7
    APEXes), 8 byte-identical; module text 346,949 bytes with 343 `%fs` sites (all `mov %fs:0x28,%reg`, stack
    protector) in 105 functions; whole text 2,092 sites.
- Alternatives measured:
  - A, leave the module's sites unpatched (they then fault and the debugger runs them, about 50-130 us each): 45,466
    executions by boot_completed in the system and vendor copies alone (keymaster 20,322, keystore2 15,306, about 106
    per process start), i.e. 2.3-5.9 s of CPU per boot, plus all Java crypto through the conscrypt copy (unprobed).
  - C, serve the original bytes to the process's own reads: needs execute-only memory, which x86 user mode on Windows
    lacks; the remaining forms (a code cache at other addresses, a hypervisor platform) are projects of their own.
  - D, no Android in rewrite mode.
- Native proof of B: the system and vendor libcrypto with 0xcc at the first byte of all 343 module sites and the
  HMAC recomputed over that text written at the expected-value offset boot redroid natively (boot_completed 9.7 s),
  every FIPS self-test service passes (52366140461).

## Decision
- Detection, once per file (pkg/sentry/mm/elfdata, beside the TextData it already computes): an ELF whose .dynsym has
  BORINGSSL_bcm_text_start/_end and BORINGSSL_bcm_rodata_start/_end. The engine computes the HMAC of the original
  module and looks for those 32 bytes in the file's read-only segments; exactly one match is the expected-value offset.
  No match or several: no fixup (and a counter), the file is treated as today.
- Fixup: when the platform patches the text piece that holds the module (ADR 0069: one piece per executable mapping),
  it returns the HMAC of the module as patched (the patched module text and the file's unchanged rodata range). The
  memory manager writes those 32 bytes into the process's private copy of the page that maps the expected-value
  offset, with the copy-on-write force path ptrace uses for POKEDATA (IgnorePermissions). If that page is not mapped
  yet (the linker maps the read-only segment first, so this is the rare order), the fixup is kept on the file's
  mapping record and applied when a mapping of that offset appears in the same address space.
- Only when the module text has patches: native mode without patches inside the module changes nothing.
- Cache: the patched-text cache entry (ADR 0066/0067) stores the 32-byte result with the delta, so a hit does not
  hash again; the entry's MAC covers it like the rest.
- Generalisation (follow-up, not this ADR): other self-checksum schemes with a stored reference (ClickHouse's checksum
  of its own code, node platform-guest-reads-patched-code) can get a fixup of their own under the same mechanism, one
  detector per scheme.

## Consequences
- Android starts in rewrite mode past init's FIPS check at no steady cost: one HMAC-SHA256 over about 350 KB per
  first patch of a libcrypto piece (cached), one copied page per process that loads libcrypto.
- The engine changes what a FIPS self-test sees: the module that runs is not the validated binary byte for byte
  (owner decision, 2026-12-29). Documented in limits.
- New coupling: a platform result (the patched-module hash) flows back into mm and onto a non-text mapping of the
  same file. Tests: an elfdata unit test (detection, unique match), a windows-sentry-guests case that loads a small
  BoringCrypto-shaped library (module bounds in .dynsym, HMAC check in a constructor) in rewrite mode and passes, and
  the windows-android-probe rewrite leg past init.
- Not covered: statically linked BoringCrypto without the bound symbols in .dynsym (none in redroid 15), and modules
  that re-run the check after a later re-patch of their text (BoringSSL checks once per process at load).

## Implementation notes (2026-12-29)
- Cache: the patched module's HMAC is memoised in runsc.exe's memory (the last 8 modules, keyed by their patched text
  and rodata bytes; at most about 3 MB), not in the patched-text cache entry on disk. Every identical libcrypto copy
  hits one entry, so an engine start hashes each distinct module once (one HMAC-SHA256 over about 350 KB, about 1-2
  ms); a hit costs reading the module's text from the stub (ReadProcessMemory) and comparing it, about 0.1-0.3 ms.
  Kept out of the on-disk format to leave textdisk's codec unchanged; no change visible to guests.
- Once per mapping, not once per address space: the fixup runs each time the piece holding the module is mapped (in
  practice once per process load of libcrypto; again only after a munmap and reload) and is idempotent (it skips the
  write when the value is already there, e.g. in a forked child). A per-address-space flag would go stale after a
  munmap and a new dlopen. Cost per run: the hit above plus a 32-byte read and, the first time, one copied page.
- Where it runs: the platform maps the piece under mm.activeMu, so mapTextPieceLocked only queues the job; the queue
  is drained by HandleUserFault and MMap after their locks are released, before the faulting thread returns to the
  guest. For every other file the cost is one atomic load per page fault and per mmap.
