# 1w: speed table, start-up split, AVX-512 and the Linux release asset

Verdict: through a Podman engine, fork+exec on Windows takes 8 to 17 times as long as on native Linux (3.3 s in native mode, 6.1 s in rewrite mode, against 0.41 s for 1000 `/bin/true`), 20k small files 21 to 24 times (25 to 29 s of the 34 to 38 s is creating them), an image pull 3.6 to 3.9 times and a small apt build 3.2 to 4.0 times, while a CPU loop is as fast (the cross-runner ratios are rough: the Windows runner's CPU was an Intel Xeon 8573C, the Linux runner's an AMD EPYC 7763).

Nodes: `ops-perf-baseline-table`, `platform-avx512-default-check`. Branch `speed-baseline`, no change to the Sentry or the platform: new guest, test case, scripts and workflow jobs only.

## 1. Speed table

Job `speed` of `windows-profile` (`gh workflow run windows-profile --ref <branch> -f jobs=speed`), run 46203730083. The same five workloads through a Podman 6.2.0 engine, three times each, median shown:

- **Windows**: the engine in `runsc.exe` (erofs root, `--overlay2=root:memory`, standard user) in the three modes, one after the other on one runner (`tools/windows/podman/speed-run.ps1`).
- **Linux runsc**: the engine in this branch's `runsc` (systrap, same flags) started through docker, and **Linux native**: `podman system service` on the host, both on one runner (`tools/windows/bench/speed-driver.sh`).
- Workloads (`tools/windows/bench/speed-inner.sh`, in an alpine container, timed with `/proc/uptime`): 1000 x `/bin/true` in a shell loop; 20k files of 1 KiB in 2000 directories (create with awk, stat with `find | xargs stat`, `rm -rf`); an awk loop of 30M iterations. Image pull: debian 12 slim after `rmi`. Build: `FROM debian:12-slim`, `apt-get update && apt-get install file`, `--no-cache` (network included). A failed command would print `fail`; none did.

| workload (median of 3, seconds) | Windows native (Intel Xeon 8573C) | Windows rewrite (same) | Windows rewrite-fxsave (same) | Linux runsc, systrap (AMD EPYC 7763) | Linux native (same) |
|---|---|---|---|---|---|
| fork+exec, 1000 x /bin/true | 3.31 (8.1x) | 6.13 (15.0x) | 6.85 (16.7x) | 2.86 (7.0x) | 0.41 |
| 20k small files: create+stat+delete | 38.19 (24.2x) | 33.89 (21.4x) | 34.16 (21.6x) | 7.50 (4.7x) | 1.58 |
| &nbsp;&nbsp;create | 28.52 | 24.49 | 25.80 | 3.31 | 0.92 |
| &nbsp;&nbsp;stat | 0.81 | 0.79 | 0.84 | 2.04 | 0.13 |
| &nbsp;&nbsp;delete | 8.01 | 7.69 | 7.67 | 2.20 | 0.53 |
| CPU loop (awk, 30M iterations) | 18.04 (0.7x) | 20.21 (0.8x) | 20.26 (0.8x) | 25.12 (1.0x) | 24.60 |
| image pull (debian 12 slim) | 10.36 (3.9x) | 10.10 (3.8x) | 9.67 (3.6x) | 5.11 (1.9x) | 2.65 |
| apt build (apt-get update + install) | 10.81 (3.2x) | 13.14 (3.8x) | 13.64 (4.0x) | 6.28 (1.8x) | 3.42 |

The factor in brackets is the time over Linux native. **Windows against Linux is rough**: different runners and CPUs (the CPU loop is 0.7 to 0.8 times on the Windows runner, so about that much of every Windows ratio is the CPU). The three Windows columns share one runner, the two Linux columns share another, so the mode-to-mode and runsc-to-native comparisons are sound. Reading: file creation dominates the small-file case on Windows (25 to 29 s for 20k files, 7 to 9 times Linux runsc, whose own overhead is 3.6 times native), stat is the one operation where Windows beats runsc on Linux; the rewrite modes add 1.9 to 2.1 times to fork+exec over native mode but nothing to file work.

Earlier, partial runs (46201458318 with the Linux native column on an Intel Xeon 8573C, 46202010916) gave the same picture with other CPUs; they are not used here. Run 46200976268 printed `pull 0.08 s` for commands that had failed; the scripts now print `fail`.

## 2. Start-up split

Job `startup` (`jobs=startup`, run 46206017462, one runner: AMD EPYC 9V74, `GVISOR_PROFSTATS=1`). The platform's counters are only printed when `runsc.exe` exits, so each number is one life: the engine (start until the API answers, polled every 0.2 s, then stopped), and one-shot `runsc run` of the engine's own bundle (same erofs root, mounts, flags) running `/bin/true`, `python3 -c pass`, and two of them. "Patching" is the sum of the `winstub text:` counters (scan, patch, section and cache) over all address spaces, not wall time. `runsc exec` cannot be used on an engine: a container started with `run` serves only state, kill and memdump (`runsc/winrunsc/control_windows.go`). Medians of 3.

| | native | rewrite | rewrite-fxsave |
|---|---|---|---|
| engine start until the API answers, wall | 7.79 s | 4.12 s | 4.08 s |
| of that life, patching | 2.02 s (225 texts) | 2.40 s (225 texts) | 2.59 s (225 texts) |
| one-shot `/bin/true`, wall / patching | 1.33 s / 0.10 s | 1.52 s / 0.15 s | 0.69 s / 0.16 s |
| one-shot `python3 -c pass`, wall / patching | 1.91 s / 0.27 s | 10.40 s / 0.40 s | 9.39 s / 0.37 s |
| two `python3 -c pass`, wall / patching | 2.29 s / 0.26 s | 15.10 s / 0.43 s | 14.27 s / 0.44 s |

- **Engine start**: patching is 2.0 to 2.6 s, in the rewrite modes about 60 % of the 4.1 s until the API answers (the patching total includes the engine's stop, so it overstates the start a little; texts patched in parallel add up beyond wall time). The native column's 7.79 s is a cold first round in the median of three (an earlier run on another runner: 3.3 s, 1 sample); treat the native wall as noisy.
- **First python3 exec**: patching python3 and its libraries is 0.1 to 0.3 s (12 texts, 240 to 340 ms for "patched, first time"), about 0.6 s of wall natively. In both rewrite modes the exec takes 8.7 to 8.9 s more than `/bin/true`, and almost none of it is patching: the counters of the python3 life show **85,624 `%fs` executions through the debugger** ("no window of 7 bytes", 1293 sites that cannot get a veneer because no 7-byte window fits there), and 7.6 s between the Sentry's resume and the return of 507 syscalls (guest plus platform), against 24 ms natively. Debian's python3 in `sentryguest` (docs/results/1t-pie-cache.md) did not show this; the Fedora python3 of the Podman image does. That is a finding for the platform track, not fixed here.
- A second `python3 -c pass` costs 4.7 to 4.9 s more in the rewrite modes (patching does not repeat, the debugger path does), 0.4 s natively.

## 3. AVX-512

Question: is AVX-512 still hidden from guests, as the engine once hid it after the GC crash that turned out to be the `%fs` repair (docs/results/1m-platform-repair.md)?

Verdict (AVX-512): AVX-512 is not hidden from guests: the guest's own CPUID shows it on every runner CPU that has it (Zen 5, Zen 4, Emerald Rapids), zmm0, zmm16, zmm31 and k1, k7 survive raw syscalls, a signal raised in a syscall and timer signals in native and rewrite modes, the only mask is the forced fxsave test mode, and `WINSTUB_KEEP_AVX512`, which nothing read, is removed.

- **Code and scripts**: no CPUID, XCR0 or `GODEBUG` masking remains. The guest executes `cpuid` and `xgetbv` itself (Windows has no CPUID faulting), so the Sentry's feature set cannot hide anything from it. The one mask is `pkg/cpuid/native_amd64.go` for `WINSTUB_FPMODE=fxsave`, which removes AVX, XSAVE, AMX and friends from the *Sentry's* feature set (`/proc/cpuinfo`, hwcaps, xsave size) to test the fxsave path; ADR 0002 already lists the `GODEBUG` hack as removed. `WINSTUB_KEEP_AVX512` was set by `fs-flakes`, `windows-glibc-diag`, `windows-runsc`, `windows-sentry-guests` (via `Set-Leg -KeepAvx512`), `ci-run.ps1` and `mem-run.ps1`, and read by no code; all of those are cleaned up.
- **Guest** `test/guests/avx512` (`probe` prints CPUID leaf 7, XCR0 and the xsave sizes; `state` loads zmm0, zmm16, zmm31, k1, k7 in one asm block, runs 8 raw `getpid` syscalls, or a raw `kill(getpid(), SIGUSR1)` whose handler overwrites all of them, or spins until a 2 to 4 ms `ITIMER_REAL` signal, and compares), run by `runsctest -only avx512` in every leg of `windows-runsc` (step "AVX-512 as the guest sees it"). The test also fails if the host (`x/sys/cpu`) has AVX-512F and the guest does not see it.
- **Results** (guest output, runs 46200459998, 46200737614, 46201182241, 46202022652; the runner CPU varies per job):

| mode | runner CPU | guest CPUID | xcr0 | xsave size | zmm/k state |
|---|---|---|---|---|---|
| native | AMD EPYC 9V45 (Zen 5) | avx512f dq ifma cd bw vl vbmi vnni | 0xe7 | 2432 | ok |
| native | Intel Xeon 8573C (Emerald Rapids) | the same | 0x600e7 (AMX) | 11008 | ok |
| rewrite | AMD EPYC 9V74 (Zen 4) | the same | 0xe7 | 2432 | ok |
| rewrite-fxsave | AMD EPYC 9V45 (Zen 5) | the same | 0xe7 | 2432 | syscalls ok, **signals lose it** |
| native, rewrite, rewrite-fxsave | AMD EPYC 7763 (Zen 3) | no AVX-512 | 0x7 | 832 | skipped |

- **fxsave mode on an AVX-512 CPU loses the state over signals**, as it must: the mode saves 512 bytes and hides AVX from the Sentry while the guest's CPUID still shows an AVX-512 host (zmm0 and the k registers come back as the handler left them). No real CPU has AVX-512 without XSAVE, so this is not changed; `runsctest` tolerates exactly the two signal rounds there and nothing else (a lost register after plain syscalls would still fail).
- **Not covered**: rewrite mode on Intel and native mode on Zen 4 did not land on a runner in these runs; the state test passed on three different microarchitectures and both fs modes, but not on every pairing.

## 4. `runsc-linux-amd64` of the release

Job `release-runsc` (`jobs=release-runsc`, run 46200791425) downloads `runsc-linux-amd64` of the latest release (v0.2.0, 19.5 MB, static, built with `go build ./runsc`) and runs it alone, then with the sidecars next to it.

Verdict (release asset): the Linux `runsc` of the release does not run a container alone, because it needs the sentry and its sidecars in a `gvisor-bin` folder next to it.

- Alone, rootless or as root: `creating container: cannot create sandbox: ... sidecar "gvisor_sentry" not usable: stat .../gvisor-bin/gvisor_sentry: no such file or directory` (exit 128).
- With only `gvisor_sentry` (built from this branch, 58 MB): the next one is missing (`gvisor-sentry-prewarmer`); the loader checks a fixed list.
- With the sidecars of upstream's `gvisor.tar.bz2` (`gvisor_sentry` 56 MB, `gvisor-sentry-prewarmer`, `runsc-fd-parking`, `gvisor-proc-umounter`, `runsc-netgofer` 19 MB, `checkpointgofer` 49 MB, `runsc-metric-server` 22 MB; about 145 MB, three of them tiny helpers): `runsc --rootless --network=none --platform=systrap do /bin/true` exits 0.
- The list is `runsc/gvisorbinaries/gvisorbinaries.go` (`GVISOR_SIDECAR_BINARIES_DIR` can point elsewhere); in this tree the pieces are `runsc/cmd/sentry`, `runsc/checkpointgofer`, `runsc/cmd/netgofer`, `runsc/prewarmer/prewarmer.c`, `runsc/fdparking/fdparking.c`, `runsc/procumounter/procumounter.c` and the metric server. The sidecars' release match check can be relaxed with `--sidecar-release-enforcement-policy`.
- Proposal (not done here, `release.yml` is unchanged): ship the Linux build as a tarball `runsc-linux-amd64.tar.gz` holding `runsc` and `gvisor-bin/` (sentry, prewarmer, fd-parking, proc-umounter, netgofer, checkpointgofer, metric server) built from the same commit, or drop the bare asset. Podman-portable already ships the sentry next to its runsc; the bare file is of use to nobody.

## Not done, for the owner

- The `%fs` debugger runs of Fedora's python3 in the rewrite modes (section 2): a platform defect worth a node and a look at the 1293 "no window of 7 bytes" sites.
- Network speed is not in the table (fork+exec, files, CPU, pull and build only).
- Gates: this branch changes no runtime code; `windows-platform`, `windows-runsc`, `windows-sentry-guests` and `podman-windows` (native, rewrite, rewrite-fxsave, runs=2) were green on commit 1de58c2b5 (runs 46203739196, 46203757375, 46203733784, 46203736195).
