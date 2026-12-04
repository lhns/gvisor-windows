# 3v: AppContainer stubs without the start cost

Verdict: a stub can run as an LPAC AppContainer and start as fast as under lockdown. The 210 ms of results 3m was ASLR, not the AppContainer. 3m's relocatable stub turned on bottom-up and high-entropy ASLR. The stub's loader then spends 120 to 160 ms between loading ntdll and kernel32, with or without an AppContainer, and the kernel scatters allocations into the guest range, so no stub was recycled. `WINSTUB_SANDBOX=appcontainer` builds the low-box token in the engine (`NtCreateLowBoxToken`) and passes it to the reserved creation (ADR 0035) with the LPAC opt-out. Each stub gets a fresh random package SID, and the relocatable image runs with that ASLR off. The variant denies everything lockdown denies, plus the AFD socket, a TCP connect to a host loopback listener, HKCU and HKLM, and another stub. A new stub starts in 3.0 to 4.4 ms, against 2.7 to 3.9 ms under lockdown in the same run. It is off by default (ADR 0046); the owner decides the default.

Node: `platform-stub-network-block`. Branch `appcontainer-stubs`.

## Where 3m's 210 ms went

The sweep of windows-platform traced `TestStubStart` (`WINSTUB_TRACE=1`, timestamps in the engine and per debug event of the stub) under 3m's exact start: `lpac` through CreateProcess, the relocatable image, ASLR on. The start check, which now refuses that layout, was skipped for the row. Run 47240957129, admin, first new stub:

| step | 3m's lpac start | the same with ASLR off | no AppContainer, ASLR on (off / lockdown) |
|---|---|---|---|
| AppContainer profile and grants (once per engine) | 7.8 ms | 8.8 ms | - |
| creation (CreateProcess with the AppContainer attribute) | 1.7-2.4 ms | 1.7-2.1 ms | 1.0-2.0 ms |
| ntdll loaded to kernel32 loaded (in the stub's loader) | 119 ms | 1.2 ms | 106 / 107 ms |
| kernel32 to the loader breakpoint | 11 ms | 1.6 ms | 20 / 22 ms |
| new address space (`STUBSTART`, 8 starts) | 123-141 ms | 3.5-15 ms | 119-155 / 122-137 ms |
| recycled stubs | none ("guest memory left at ...") | yes | none |

So the cost follows ASLR, not the AppContainer (3m measured about 210 ms on an older layout; the same arm is 123-141 ms today). The engine's AppContainer start pays none of it (run 47232598189, traced):
- tokens (a random SID, the primary and impersonation low-box tokens): 0.1-0.2 ms per stub;
- creation (`NtCreateUserProcess` with the token and LPAC attributes): 0.7-1.0 ms, as under lockdown (0.8 ms);
- ntdll loaded to the loader breakpoint: 2.7-3.6 ms, as under lockdown (3.2 ms);
- no profile, no grant, no named-object directory: a stub starts without them (TestStubLowboxProbe, removed after run 47215534156: every combination of base token, grant and directory reached the loader breakpoint, in 5-8 ms from the creation call as admin).

## What the kernel does with a low-box token

- It relocates the image whatever the creation path: the fixed-base stub (0x7100_0000_0000 or 0x140000000) fails with 0xC0000269 `{Illegal System DLL Relocation}` on `NtCreateUserProcess` too, and with `FORCE_RELOCATE_IMAGES_ALWAYS_OFF` (run 47229262017). The relocatable copy of the stub (its code has no absolute references into the image) starts.
- A relocatable image turns on bottom-up and high-entropy ASLR for the process. With `BOTTOM_UP_ASLR_ALWAYS_OFF | HIGH_ENTROPY_ASLR_ALWAYS_OFF` the PEB, TEB and stack go where they go for the fixed-base stub.
- Its stack usually follows the 2 MiB block at 0x80000000, as [0x80000000,0x80240000) (283 to 290 of 300 creations), instead of lying inside it. A 256 KiB block that lockdown keeps at [0x10000,0x50000) moves between 0x10000 and 0xC0000, and with the old reserve start (0x200000) it landed at [0x180000,0x200000) and [0x1C0000,0x200000), across the guest's start (runs 47225785003, 47229262017). The creation reserve now starts at the stub area (0xC0000), and the guest-range hole ends at 0x80240000, for every variant.
- Layout census (TestStubLayout, 300 AppContainer and 100 lockdown creations, in each of the four suite passes of run 47238659629): every layout lies below 0xC0000 or in the hole; 11 distinct layouts for the AppContainer per pass, one for lockdown ([0x10000,0x90000) and [0x80000000,0x80200000)).
- The engine's own token cannot be the base of a per-engine SID: with one SID per engine another stub opens (`open_other_stub` status 0, run 47232598189). One SID per stub closes it, and costs 0.1 ms.

## Isolation

TestStubEscape, `WINSTUB_SANDBOX=appcontainer` with mitigations and job, admin and standard user (runs 47232598189, 47240957129):

| a guest's direct NT call | lockdown (ADR 0040) | appcontainer |
|---|---|---|
| create or read a file in the user's profile | 0xC0000022 | 0xC0000022 |
| open the engine process | 0xC0000022 | 0xC0000022 |
| open another stub | 0xC0000022 | 0xC0000022 |
| HKCU `Software` | 0xC0000022 | 0xC0000022 |
| HKLM `CurrentVersion` | 0xC0000022 | 0xC0000022 |
| named pipe with runsc's control-pipe security descriptor | 0xC0000022 | 0xC0000022 |
| AFD socket (`\Device\Afd\Endpoint`) | **success** | 0xC0000022 |
| TCP connect to a host loopback listener | **accepted** | 0xC0000022, no connection |

Token as the engine reads it (`TestStubToken`): integrity 0 (untrusted), restricted, AppContainer, 1 privilege, win32k off, child processes restricted, in our job. The test now asserts the AFD, connect and HKLM rows for this variant.

## Cost

Gates on 4ddc76f739 (the code of this branch; later commits change CI tooling only), each with the default legs and `-appcontainer` legs:

| gate | run | result |
|---|---|---|
| windows-platform, sandbox sweep (admin and standard user) | 47246544115 | 6 legs x 78 tests ok, sweep ok |
| windows-sentry-guests | 47246549147 | success, 138 lines of the appcontainer engine |
| windows-runsc (the standard-user steps get the variant since b8c2c7c5fb) | 47246554302, 47253510038 | success |
| podman-windows, 3 modes x (default, appcontainer) | 47246559771 | all steps pass |
| windows-profile appspeed, default sandbox | 47246564411 | stage2-check 0 FAIL |
| windows-profile appspeed, appcontainer in all three modes | 47355962527 (12eaede76b) | stage2-check 0 FAIL; each engine logs `sandbox appcontainer` |

Speed, appcontainer against lockdown, native mode, three alternated pairs (run 47337248294; each engine logs the variant it ran):
- app table, 24 rows: median of the row medians 0.0%, geometric mean -2.3% (appcontainer faster). Single rows swing by up to 49% between pairs in both directions (java 8 threads, node -e 0, pg_test_fsync); pgbench -i -s 5 is -17% (pairs +15%, -17%, -21%).
- dyn-forkexec (fork and exec loops, 100 or 20 execs, 3 modes x 4 loops, text cache on), run in both orders because whichever arm runs first pays for it: appcontainer after lockdown (47337248294) median -2.1%, with rewrite busybox-true100 +18%; appcontainer first (47369380514) median -0.2%, with that row 0.0% and native bash-true100, the job's first loop, +18% instead. Averaged over both orders every row is within +-8.3% (geometric mean -0.3%). Lockdown against lockdown (47316220106) moves rewrite busybox-true100 by +10% too.
- So the fork-heavy loops are within the 10% target and a new stub starts within 2x of lockdown (3.0-4.4 ms against 2.7-3.9 ms).

Earlier windows-profile runs of this branch (47246564411, 47275485257, 47316220106) did not measure the AppContainer: `Set-Leg` reset `WINSTUB_SANDBOX` after the arm's environment was set, so both arms ran lockdown (fixed in 12eaede76b; the uploaded engine log of each arm shows its `winstub: sandbox` line). Their lockdown-against-lockdown pairs give the noise floor: up to +-15-45% per row, -0.3% median.

Default-visible: the creation reserve and the guest-range hole (above) apply to every variant, so the guest range loses 256 KiB more, [0x80200000,0x80240000).

Open, under lockdown with this branch's reserve and hole: in run 47275485257 the stage2 row rewrite steady start was 3.07x of Linux runsc (FAIL, limit 3x; 2.86x with appcontainer in run 47355962527). In the same run the native arm hung in the java steps of round 2 for 142 minutes; no engine log was kept then. Twelve more arms with hang dumps (runs 47316220106 and 47337248294) did not hang. Whether the reserve and hole change has a part in it is not shown either way.

## Reproduce

`gh workflow run windows-platform --ref appcontainer-stubs -f only=Stub -f legs=native`: the sweep (artifact `sandbox-variants`, `sandbox.txt`) runs the escape, token and start tests per variant, as admin and as a standard user, plus a traced start per row (`*-trace.txt`). A `-appcontainer` suffix on a leg (`native-appcontainer`) runs any Windows gate with `WINSTUB_SANDBOX=appcontainer`.
