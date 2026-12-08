# Stage 1 on the dev VM: podman-portable's own CI app check (Java, postgres with restart and port, nginx) against a given build,
# in the short home (Unix socket path limit). Mode: whatever the VM's CPU gives (rewrite-fxsave).
param([Parameter(Mandatory)][string]$Exe, [string]$DataHome = 'C:\Users\pierr\AppData\Local\Temp\ppgv')
$env:LOCALAPPDATA = $DataHome
$dir = Split-Path $Exe
$shim = Join-Path $dir 'podman.cmd'
Set-Content -Encoding ascii $shim "@`"$Exe`" podman %*"
$repo = 'C:\Users\pierr\AppData\Local\Temp\claude\8904a57a0b41a870\5b82459d-d3a0-4698-b01c-fe7c01def0df\scratchpad\podman-portable'
$ctl = Join-Path $dir 'engine-ctl.ps1'
@"
param([string]`$Action = 'start')
if (`$Action -eq 'restart') { & '$Exe' stop; & '$Exe' start }
else { & '$Exe' `$Action }
"@ | Set-Content $ctl
$t0 = Get-Date
& $Exe --version
& $Exe start 2>&1 | Select-Object -Last 3
& $shim rm -f pg pg2 pg3 pgp web *> $null
& "$repo\ci\app-check.ps1" -Podman $shim -EngineCtl $ctl -AppsDir "$repo\tests\apps"
"exit $LASTEXITCODE"
"=== defender: " + ((Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -gt $t0 } | ForEach-Object { $_.Resources }) -join ' ')
function Get-EngineMem { ((Get-Process runsc -ErrorAction SilentlyContinue | ForEach-Object { "pid $($_.Id) ws $([int]($_.WorkingSet64/1MB)) MB priv $([int]($_.PrivateMemorySize64/1MB)) MB" }) -join ', ') }
"=== engine at end: " + (Get-EngineMem)
Start-Sleep 60; "=== engine 60 s idle: " + (Get-EngineMem)
Start-Sleep 120; "=== engine 180 s idle: " + (Get-EngineMem)
& $Exe stop 2>&1
"DONE"
