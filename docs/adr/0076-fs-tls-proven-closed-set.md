# 0076. Which %fs accesses are proven safe after a lost base, and the residual

- Status: Accepted (owner, 2026-12-24; node platform-fs-unrewritten-sites-silent)
- Date: 2026-12-24
- Builds on: ADR 0058 (which sites stay native), ADR 0075 (census and sampler, kept as the evidence)

## Context
- **When an %fs access goes wrong.**
  - With a zero base an %fs access goes to its bare operand: displacement plus registers, without the base.
  - Below 0x10000 and at or above 2^47 nothing is ever mapped in a stub process, so the access faults. The debugger then runs it with the guest's base: `fsFault` in rewrite mode, `repairFS` in native mode.
  - Anywhere else it may be mapped and is then silently wrong:
    - [0x10000, GuestMin) holds Windows' own pages and the stub's areas;
    - guest memory starts at GuestMin, which is also the guest's `mmap_min_addr` (`MinUserAddress`).
- **Owner, 2026-12-24.** The owner wants a solution, not only detectors. This ADR states what is proven, how it is tested, and the exact remainder.

## The ABI argument (checked)
- **Local-exec and initial-exec (TLS variant II).** Static TLS lies below the thread pointer, so offsets are negative. With base 0 the address is in the upper half: it faults.
  - glibc and musl on x86-64 both use variant II.
  - Go reads g at %fs:-8.
- **TCB fields.** These are at small positive offsets: glibc's tcbhead_t and struct pthread (about 2.3 KiB), musl's smaller struct pthread, bionic's slots. All are below 0x10000, so they fault.
- **General and local dynamic.** These call `__tls_get_addr`, which returns an absolute address. The %fs accesses inside it (for example DTV at %fs:8) are TCB reads.
  - .NET's JIT on linux-x64 also calls `__tls_get_addr` for thread statics; it emits no %fs access (dotnet/runtime src/coreclr/jit/helperexpansion.cpp).
- **TLS descriptors, static.** The resolver returns the static, negative offset, so the access faults.
- **TLS descriptors, dynamic: the one ABI form that can be silent.**
  - The resolver returns the address of a dlopen'd module's block minus the thread pointer, and `mov %fs:(%rax)` follows.
  - With base 0 that difference is a plain address and may be mapped.
  - This needs a module whose TLS did not fit the static surplus, accessed from that module's code.
  - Upstream GCC still defaults to the traditional dialect, but Fedora and RHEL build their packages with `-mtls-dialect=gnu2`, so such code is common in those images.
- **Outside the argument:**
  - non-ABI code that makes its own positive offsets of 64 KiB or more;
  - guest `rdfsbase`/`wrfsbase`. The Sentry gives AT_HWCAP2 = 0 on amd64, so it does not advertise FSGSBASE to the guest, and ABI software does not use these instructions.
- **JITs.**
  - HotSpot (r15 holds the thread), V8, BEAM, LuaJIT and .NET emit no %fs access in generated code. The census, rewrite mode with the poison, ran 0 unrewritten %fs instructions in their memory.
  - Wasm engines use a context register.
- **Premise: the only wrong base is 0.** Measured since ADR 0058 (TestFSBaseLostSilent: never another thread's base). Native faults are now also counted when they fit neither 0 nor the guest's base (`nFSOddBase`, logged).

## Decision
- **Patched ELF text: closed in every mode, tested.**
  - A site stays native only under ADR 0058's three proofs: displacement only, relaxed local-exec, initial-exec through a TPOFF64 GOT slot. Each proof decodes a bare address below 64 KiB or negative.
  - No TLS-descriptor form matches a proof: the access follows `call *(%rax)`, and after linker relaxation it follows a 2-byte nop. So those accesses are always rewritten into veneers that add TebFS.
  - TestFSTLSForms runs every form from patched text in native mode with a lost base at every return (`WINSTUB_FSLOSE=1`), in native mode, and in rewrite mode. Every value must be right. The forms:
    - local-exec;
    - a TCB field;
    - initial-exec through the GOT;
    - descriptors, dynamic, with a mapped bare address;
    - descriptors relaxed to local-exec and to initial-exec;
    - the 32-bit, 8-bit and store forms of the dynamic case.
- **Unrewritten code (JIT, shared executable, lazy, outside the FDEs, unrewritable encodings): closed for the standard TLS models by the ABI argument, and gated by the census.**
  - In rewrite mode with `WINSTUB_FSPOISON=1`, an unrewritten %fs instruction that runs traps, and the census checks its bare operand with the guest's registers.
  - It is a detector, not a guarantee. When Windows drops the poisoned base on a context switch, the thread runs at base 0 until its next return or debug event, and a run in that window is missed.
    - Measured: 2 missed runs in 539520 trapped ones (TestFSPoisonCensus 20 times in each of three legs, windows-platform 51838015014). Each miss was single, ended by the next return, which poisons again.
    - A site that runs k times escapes the census only if all k runs fall in such windows. The gate needs one trap per site, so it holds for any site a workload runs more than a few times.
    - (Correction of 2026-12-25: this ADR first said every such instruction traps.)
  - A mapped or undecodable one is an FS CANARY. An FS CANARY or FS TRIPWIRE fails the census run, which is podman-portable's fs-census over the all and hard sets, weekly.
  - Outside the FDEs (ADR 0042), sites are left as they are and are handled only when they fault; the census covers the ones that run.
- **Not done:** rewriting JIT pages at an exec transition. It is measured too slow and is unsound (ADR 0075). Data look-alikes such as `64 01 00` are byte-identical to real 32-bit register forms, so only traps are sound for code that is never patched.
- **Kept from ADR 0075:** the native sampler, at most 10 per second per address space, which counts any mapped bare operand it meets.
  - It decides at the platform's resume, once per return, rather than with the stub-side counter ADR 0075 names.
  - In census mode the repair routine and the pre-repair pass re-poison after each debug event: without that, a thread that continues from its event runs at base 0 again (TestFSPoisonCensus was red: one trap, then a silent miss).
- **Invariant, by construction:**
  - Windows never maps [0, 0x10000).
  - The Sentry refuses guest mappings below GuestMin.
  - So every ABI positive TCB offset faults. A stub start check asserts the first range.

## Consequences
- **The claim:**
  - Patched ELF text is closed and tested.
  - JIT and lazy code are closed for the standard TLS models by the ABI argument, gated by the census.
  - The remainder is non-standard %fs use in code that is never patched, which only a hypervisor or translation mode closes (nodes platform-hardware-acceleration, platform-binary-translation-fallback).
- **Adversarial guests (tlsmat, the second step of the matrix, windows-sentry-guests):**
  - A library built with `-mtls-dialect=gnu2`, whose 256 KiB TLS block exceeds the static surplus, is dlopen'd. Two threads started before the dlopen and two after it read and write its TLS 100000 times each.
  - It is built with Debian's glibc, with Fedora's glibc (under /fedora), and with musl. The build checks that the library reaches its TLS through `call *(%rax)` and `%fs:(%rax)`.
  - From patched text it is right in every leg. With both glibc builds the offset is a dynamic one, checked.
  - musl's dynamic path is not exercised: musl put the module's TLS within 1 MiB below the thread pointer for every thread, so its build checks the values only.
  - The same `mov %fs:(%rdi)` load and its store, copied into anonymous executable memory with the bare operand mapped to a sentinel page:
    - right with the census switch, which logs FS CANARY for both;
    - wrong on every run without it, in rewrite mode. This is the documented residual, marked known.
- Measured costs and runs: ADR 0075. This ADR's runs are on branch fs-poison.
