# 0056. The FP state format follows XCR0, not WINSTUB_FPMODE

- Status: Accepted (owner asked for the fix and did not object to the decision, 2026-12-08)
- Date: 2026-12-08
- Changes: ADR 0020's forced fxsave leg (`WINSTUB_FPMODE=fxsave`)

## Context
- `WINSTUB_FPMODE=fxsave` stood in for a CPU without XSAVE: `pkg/cpuid` removed XSAVE, AVX and related features from the Sentry's feature set, so the Sentry kept 512 bytes of FP state and the stub image saved it with fxsave64/fxrstor64.
- The guest's CPUID runs natively on Windows, so on an XSAVE host the guest still sees AVX/AVX-512 and uses them (glibc picks AVX2 routines from CPUID; numpy dispatches AVX-512).
- podman-portable's vecstate rows (workloads runs 48138974506, 48138991216) show what that costs in the forced mode. The upper state (ymm-high, and with AVX-512 zmm-high, zmm16-31 and opmask) is lost on every signal-handler return (500 of 500), in every forked child (50 of 50), and when an asynchronous signal lands. It is kept over plain syscalls, sleeps and preemption, and in native and rewrite modes everything is kept. `binary-v512`/`vector-state` failed intermittently on that cause, and runsctest's avx512 check had called the loss expected.
- Without the variable, fxsave is chosen only when OSXSAVE is clear, where no program can use AVX, so released engines were not affected unless a user set the variable.
- A hybrid (fxsave for the legacy area plus a masked xsave for the rest) was considered. The stub image switches formats by same-length in-place instruction substitution, so the hybrid needs new instruction sites. It also needs XSTATE_BV bits 0 and 1 set after each save, and the Sentry would still run the full XSAVE format. Its only gain is running FXSAVE64/FXRSTOR64 on XSAVE hosts.

## Decision
The format is chosen by the host alone: xsave with the XCR0 mask (without AMX) when OSXSAVE is set, fxsave with 512 bytes when it is not. `WINSTUB_FPMODE=fxsave` no longer changes the Sentry's feature set; where XSAVE is on it is ignored with a log line. `WINSTUB_FPMODE=xsave` on a host without XSAVE stays an error. The engine logs the chosen format, size and mask at start.

## Consequences
- Signal frames carry the extended state (`_UC_FP_XSTATE`) and fork copies it in every mode on XSAVE hosts; the vecstate rows must be kept everywhere.
- The CI legs named rewrite-fxsave now run the xsave path on every runner (all have XSAVE), the same as rewrite. The 512-byte fxsave path (the stub's fxsave64/fxrstor64, frames without xstate) has no CI coverage until a runner without OSXSAVE exists; it is unchanged code.
- `/proc/cpuinfo` in the forced mode now shows AVX like the other modes.
- The legs keep their name until the workflows are tidied; the doc of each leg should say it equals rewrite on XSAVE hosts.
- The merge speed gate (ADR 0052) compares native and rewrite only: its rewrite-fxsave pair would set this engine's xsave path against the baseline's forced fxsave, which loses upper vector state and hung that session in run 48182327069.
