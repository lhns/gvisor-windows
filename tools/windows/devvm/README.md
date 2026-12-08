# Dev VM scripts

Run on the owner's dev VM against a podman-portable exe; only the engine runs, no test programs.

- `vm-appcheck.ps1 -Exe <exe> [-DataHome <dir>]`: the app check of the release verdicts (Java, postgres with restarts, nginx), plus the engine memory at the end and after 60 s and 180 s idle.
- `aba.ps1 -Exe <exe>`: container start and fork timing, alternating sandbox variants.

Keep `-DataHome` outside `%TEMP%`: the Windows Temp cleanup deletes files by last-access age (ADR 0055; podman-portable ADR 0019). `vm-fsync.ps1` was lost to that cleanup before it was committed; results 3o and 3zb describe what it measured.
