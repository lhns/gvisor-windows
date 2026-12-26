# 0075. Unrewritten %fs sites with a mapped operand are detected, not closed; JIT code is not trapped at its first run

- Status: Accepted (owner, 2026-12-24; node platform-fs-unrewritten-sites-silent)
- Date: 2026-12-24

## Context
- **Which sites are never rewritten.** Some %fs instructions are never rewritten:
  - JIT and other writable-and-executable memory (ADR 0031);
  - shared executable memory (ADR 0059);
  - lazy anonymous text (ADR 0053);
  - lazy file text the walk did not reach (ADR 0051);
  - data-like gaps (ADR 0042);
  - unrewritable encodings;
  - translated processes (ADR 0049).
- **What base they run with.** Rewrite mode keeps the guest's base only in TebFS, so these sites run with the CPU's base: 0. Native mode keeps the right base in the CPU until Windows drops it to 0 on a context switch.
- **When that goes wrong.**
  - With base 0 the access goes to its bare operand, the address without the base. Below 64 KiB and in the kernel half nothing is mapped: the access faults, and the debugger runs it correctly (`fsFault`, `repairFS`).
  - A mapped bare operand reads or writes the wrong memory without a fault: on every execution in rewrite mode, after a base loss in native mode.
- **Census (node notes, 2026-12-23).**
  - Workloads: Java, .NET, node, rabbitmq/BEAM, openresty/LuaJIT, bun, php, ruby and goupx, in native and rewrite.
  - Only goupx ran unrewritten %fs code: its lazy anonymous text, 166 sites. All have forms a zero base faults on.
  - The look-alikes in JIT, shared and lazy memory are data.
  - Real unrewritable encodings: 0 after the VEX payload fix (TestFSVEXPayload).
  - The hole that remains is a site whose bare operand is always mapped. It never traps, so no counter sees it.
- **The owner's machine has no FSGSBASE.**
  - The engine picks rewrite mode by itself exactly when CPUID.(EAX=7,ECX=0):EBX bit 0 (FSGSBASE) is clear (`platform_windows.go` New: `rewrite := !stubasm.HasFSGSBASE()`); `WINSTUB_FSMODE` overrides it.
  - The owner's dev VM picks rewrite-fxsave by itself, so it lacks FSGSBASE, and its XSAVE is off too.
  - There, the CPU's base is the one Windows loads: 0. No program can write a 64-bit base without `wrfsbase`, and no known selector has a non-zero base.
- **Out of scope.** Closing the hole for arbitrary code means seeing every instruction before it runs: binary translation or a hypervisor (nodes platform-binary-translation-fallback, platform-hardware-acceleration).

## Options weighed
- **(a) Trap JIT code at its first run and rewrite it there.** Rejected on cost and soundness.
  - Cost, measured with WINSTUB_WXPROBE (see Measurements): HotSpot start and compile steps ran 2 to 5 times slower, from 20000 to 52000 page switches per JVM.
  - Soundness:
    - The Sentry writes guest memory through its own mapping (read(), copy-out), and another process can write shared memory. Neither passes the stub's page protection.
    - BEAM keeps its writable alias mapped, so writes through it are never seen.
    - A linear sweep of a page hits data look-alikes (up to 83000 per JVM step), and patching them corrupts data (ADR 0053, 0059). A flow walk misses indirect entries.
  - It would also reverse ADR 0031.
- **(b) Scan at mprotect(PROT_EXEC) or at a page's first fetch.** This is the lazy path that exists (ADR 0047, 0051). It sees only guests that respect W^X. HotSpot's and V8's code caches are writable and executable, and .NET's and BEAM's are aliased.
- **(c) Keep the real base in the CPU.** No mechanism is known. The x64 context holds no FS base, and a reload on every resume is refuted (ADR 0058: the losing switch is invisible). It also does nothing for rewrite mode.
- **(d) A poisoned base: P = 0xFFFF800000000000** (canonical, kernel half), written with `wrfsbase` where rewrite mode leaves 0.
  - Any user-half operand plus P is in the kernel half (#PF). A negative one gives a non-canonical address (#GP, reported at address -1).
  - So every unrewritten %fs access traps and `fsFault` runs it with TebFS.
  - It needs FSGSBASE. On such CPUs rewrite mode exists only when forced, which is the case on CI's rewrite legs.
  - It does not close the hole: after a context switch drops the base to 0, a CPU-bound thread runs at 0 until its next return. A mapped-operand site, though, is wrong on every execution, so one trap is enough to find it.

## Decision
1. **Census switch (first step): `WINSTUB_FSPOISON=1` in rewrite mode on FSGSBASE CPUs, diagnostics only**, run on the rewrite legs of CI workloads.
   - The stub writes P on every return. The debug loop writes it into the other running threads at each event, as preRepairOthers does in native mode.
   - Every unrewritten %fs instruction that runs then traps into the existing counters. This makes the blind spot measurable.
   - Cost: one debug event per execution of an unrewritten site, which is today's cost for the faulting forms.
2. **Native mode: a sampled poison as a detector, at most once per 100 ms per address space** (on by default; `WINSTUB_FSSAMPLE=0` turns it off). The stub counts its returns and poisons one in K; debug events alone would miss threads that cause none.
   - A sampled thread's next %fs access faults. A per-thread "poisoned" flag lets `repairFS` take the fault, including #GP at -1, reload the base and count the site by kind of code and form.
   - Measured cost: a repair event's handler takes 0.27 to 0.41 ms. At 10 samples a second that is at most 4 ms per second (0.4 % of a core).
   - The rate is the same order as the natural loss rate (25 to 60 per second per busy thread, TestFSBaseLostSilent), so counted sites track the real exposure within a small factor.
3. **Without FSGSBASE (the owner's VM): a logging detector, best effort; no closure exists.**
   - Executable bytes are swept where they become visible: a lazy page's first fetch (already done), the written range when a writable alias of shared memory is unmapped, and writable-and-executable views at mapping and then by sampling.
   - Candidates are TLS-typical forms a zero base does not provably fault on: a REX.W load, store or arithmetic through a base or index register, or a displacement of at least 64 KiB with no register.
   - Each candidate is logged (`FS CANARY`). While debug registers are free (four, shared with ADR 0051), it also gets a hardware execute breakpoint, which changes no byte; if it runs, the debugger runs it with the right base.
   - The sweep must use a 0x64-byte prefilter. The decoding sweep measured 40 to 120 µs per 4 KiB page (Measurements), so a full pass over a 12 to 20 MB code cache costs 0.1 to 0.6 s. The prefilter's cost is not measured yet.
   - Not built: deferred until the census switch finds a real candidate.
4. **Deferred:** rewriting the flow-reached sites of lazy anonymous text (measured need 0), and a ud2 for unrewritable encodings. The leftovers after the VEX fix (`64 2e 00 55 2e`, `64 36 02 00`, `64 6f`) are data, and a ud2 would change guest bytes.

## Consequences
- The hole stays open. It becomes measurable on CI (1), detectable in native mode (2), and logged on machines without FSGSBASE (3).
- The canary keys of fs-canary stay the census.
- Open:
  - Exposing FSGSBASE and XSAVE to the owner's dev VM (a hypervisor CPU setting) would move it to native mode, which the detectors cover better.
  - Translated processes (native only) are not covered.
- Tests (fspoison_windows_test.go): TestFSPoisonCensus (a guest running `mov %fs:(%rax)` with rax pointing to mapped memory, from writable-and-executable memory: rewrite with WINSTUB_FSPOISON=1 traps it), TestFSSampledPoison (2), TestFSTLSForms.
- ADR 0076 proves which %fs accesses a lost base cannot turn silently wrong (the closed set) and bounds the census's miss rate.

## Measurements
- WINSTUB_WXPROBE (branch fs-blindspot-probe, diagnostics only, never merged) emulates option (a)'s page switching and sweeps each page that turns executable. Runs: windows-profile 51454751114, podman-portable workloads 51454757620.
- Validity:
  - No failed protection change, no page at the ping-pong cap, and no probe keys in the base steps.
  - Guest output was the same with and without the probe; every workload check passed.
  - BEAM's numbers are a lower bound (its alias stays mapped).

| Workload (native / rewrite) | Page switches (debug events) | Event time | Wall time without → with probe |
|---|---|---|---|
| Java jshell | 45497 / 52111 | 10.7 / 4.6 s | 2.8 → 15.1 s / 2.3 → 9.1 s |
| Java javacheck | 19812 / 21725 | 5.0 / 1.8 s | 1.4 → 7.5 s / 1.3 → 4.3 s |
| Java threads | 2077 / 1728 | 0.47 / 0.16 s | 0.55 → 1.17 s / 0.62 → 0.83 s |
| .NET aspnet session (4 starts, one with W^X off) | 20462 / 20455 | 2.2 / 1.3 s | start 3.8 → 3.7 s, W^X off 3.0 → 4.7 s (native) |
| .NET workload (W^X on, shared) | 1401 / 1491 | 0.17 / 0.12 s | checks pass |
| node workload (npm ci, jest, tsc) | 9840 / 9800 | 1.7 / 1.3 s | npm ci on the share within noise |
| rabbitmq (BEAM, shared) | 5680 / 5687 | 0.97 / 0.76 s | checks pass |

- The Java figures cover short start-and-compile steps; steady state is not measured.
- Sweep of a page turned executable: 40 to 120 µs (Java 70 to 120, node 56 to 71, .NET 40 to 50, BEAM 72 to 86), the read included.
