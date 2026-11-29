# 0028. The stub executable is one file per build at a stable path

- Status: Accepted
- Date: 2026-11-29

## Context
Every runsc start wrote the stub process image to a fresh `%TEMP%\winstub-<random>.exe` and removed it on exit, so each start made a new executable file in TEMP and started it as a debuggee. On the development VM, from 2026-11-29 01:00, Microsoft Defender's behaviour monitoring flagged these files (`Behavior:Win32/DefenseEvasion.A!ml`) and blocked `CreateProcess` with `ERROR_VIRUS_INFECTED`. That blocked every engine start, v0.4.0 included, and was reported as `creating process: out of memory` (docs/results/2u-host-opens.md). The stub's bytes depend only on the build, not on the host or the run.

## Decision
- The stub is `winstub-<first 8 bytes of its SHA-256, hex>.exe`. It sits next to `runsc.exe` when that folder is writable (podman-portable's version folder, the CI bin folder), else in `%LOCALAPPDATA%\gvisor-windows\stub`.
- It is written once (a temporary file, then a rename) and reused while its bytes match. It is not removed on exit.
- The stub's bytes, name and start sequence are not tuned to avoid detection. The goal is to behave like installed software (one file, one hash, one place), not to evade a scanner.

## Consequences
- Each start runs the same file from the same place, and an exclusion or allow decision for that one file holds across starts.
- A behaviour detection can still fire: the stub is still started suspended under a debugger and gets remote threads. If it does, the cause now shows in the engine's `.err` file (winstub `reportStartFailure`).
- Every build leaves one small file (under 2 KiB) next to its runsc.exe or in the cache folder, and old ones are not cleaned up there.
