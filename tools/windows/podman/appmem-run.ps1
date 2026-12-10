# Engine memory after podman-portable's app check (docs/results/3zc-engine-working-set.md), one leg, as the standard CI user.
# A leg is a podman-portable bundle in the zip layout (launcher, runsc.exe, podman.erofs and payload.json side by side; the
# workflow may have put another commit's runsc.exe in it) running ci/app-check.ps1 of a pinned podman-portable checkout.
# Appends "MEMLEG <label> <point> ..." lines (host counters of the engine's runsc.exe and its child processes) to
# -Out\memleg.txt and writes a Sentry memdump (runsc/winrunsc/memdump_windows.go) at the points marked dump:
#   start (fresh engine, images pulled), before-stop-N / after-start-N (the app check's engine restarts, through -EngineCtl),
#   after-check (dump), idle60 (host only), idle180 (dump, then FreeOSMemory and the counters again).
# No client call during the idle window. -Extra K=V+K=V: environment of the leg; MODE=native|rewrite|rewrite-fxsave|default (ci/leg.ps1 Set-Leg modes)
# picks the platform mode as podman-portable's acceptance.ps1 does (default here: rewrite-fxsave, the dev VM's mode).
param([Parameter(Mandatory)][string]$Bundle, [Parameter(Mandatory)][string]$Label, [Parameter(Mandatory)][string]$Out,
  [Parameter(Mandatory)][string]$AppCheck, [Parameter(Mandatory)][string]$DataHome, [string]$Extra = '')
$ErrorActionPreference = 'Continue'
$mode = 'rewrite-fxsave'
$pairs = @()
foreach ($kv in ($Extra.TrimStart('+') -split '\+' | Where-Object { $_ })) {
  $k, $v = $kv -split '=', 2
  if ($k -eq 'MODE') { $mode = $v } else { $pairs += , @($k, $v) }
}
# The mode first, so an explicit -Extra variable (WINSTUB_FPMODE=...) still wins.
if ($mode -ne 'default') {
  if ($mode -notmatch '^(native|rewrite|rewrite-fxsave)(-noreserve)?(-lockdown|-appcontainer)?$') { throw "unknown mode $mode" }
  . "$PSScriptRoot\..\ci\leg.ps1"
  Set-Leg $mode
}
foreach ($p in $pairs) { Set-Item "Env:$($p[0])" $p[1]; Write-Host "env $($p[0])=$($p[1])" }
# Set here, not through run-as-standard-user -Environment (that hands the runner's environment to the user, run 46493300241).
New-Item -ItemType Directory -Force $DataHome, $Out | Out-Null
$env:LOCALAPPDATA = $DataHome
$env:RUNSC_MEM_DUMP = '1'
# Global: Invoke-MemRestart runs from the -EngineCtl script, where $script: is that script's scope.
$global:ML = @{ Label = $Label; Out = $Out; Home = $DataHome; Exe = "$Bundle\podman-portable.exe"; Restarts = 0; Seq = 0 }
$podman = "$Bundle\podman.exe"   # the launcher under that name (hard link made by the workflow)

function Get-MemTree([int]$rootPid) {
  $all = Get-CimInstance Win32_Process
  $ids = [System.Collections.Generic.HashSet[uint32]]::new(); [void]$ids.Add($rootPid)
  do { $n = $ids.Count; foreach ($p in $all) { if ($ids.Contains($p.ParentProcessId)) { [void]$ids.Add($p.ProcessId) } } } while ($ids.Count -ne $n)
  Get-Process -Id ([int[]]$ids) -ErrorAction SilentlyContinue
}
# One point: host counters first (a memdump allocates), then optionally the Sentry's own breakdown.
function Write-MemSample([string]$Point, [switch]$Dump, [switch]$Free) {
  $m = $global:ML
  $f = Get-Item "$($m.Home)\podman-portable\instances\default\engine.json" -ErrorAction SilentlyContinue
  if (-not $f) { "MEMLEG $($m.Label) $Point no-engine" | Tee-Object -Append "$($m.Out)\memleg.txt" | Write-Host; return }
  $s = Get-Content -Raw $f.FullName | ConvertFrom-Json
  $ps = @(Get-MemTree $s.PID)
  $r = $ps | Where-Object Id -eq $s.PID
  if (-not $r) { "MEMLEG $($m.Label) $Point no-process pid=$($s.PID)" | Tee-Object -Append "$($m.Out)\memleg.txt" | Write-Host; return }
  $kids = @($ps | Where-Object Id -ne $s.PID)
  $o = Get-CimInstance Win32_OperatingSystem
  $line = 'MEMLEG {0} {1} pid={2} uptime={3} ws={4} priv={5} peakws={6} kids={7} kidws={8} kidpriv={9} syscommit={10} runsc={11} kidnames={12}' -f $m.Label, $Point, $s.PID,
    [int]((Get-Date) - $r.StartTime).TotalSeconds, [int]($r.WorkingSet64 / 1MB), [int]($r.PrivateMemorySize64 / 1MB), [int]($r.PeakWorkingSet64 / 1MB),
    $kids.Count, [int](($kids | Measure-Object WorkingSet64 -Sum).Sum / 1MB), [int](($kids | Measure-Object PrivateMemorySize64 -Sum).Sum / 1MB),
    [int](($o.TotalVirtualMemorySize - $o.FreeVirtualMemory) / 1KB), "$((Get-FileHash $s.Runsc -ErrorAction SilentlyContinue).Hash)".PadRight(12).Substring(0, 12),
    ((@($kids | ForEach-Object ProcessName) | Sort-Object -Unique) -join '/')
  $line | Tee-Object -Append "$($m.Out)\memleg.txt" | Write-Host
  if ($Dump) {
    $m.Seq++
    $a = @('memdump'); if ($Free) { $a += '-free' }
    $d = Start-Process -FilePath $s.Runsc -ArgumentList ($a + @($s.ID, "$($m.Out)\$($m.Label)-$($m.Seq)-$Point")) -NoNewWindow -PassThru
    if (-not $d.WaitForExit(90000)) { Write-Host "memdump ${Point}: no answer in 90 s"; $d.Kill() }
  }
}
# The app check's engine restarts (-EngineCtl restart): the engine's state before it stops and right after the new one answers.
function Invoke-MemRestart {
  $m = $global:ML; $m.Restarts++
  Write-MemSample "before-stop-$($m.Restarts)" -Dump
  & $m.Exe stop
  & $m.Exe start
  Write-MemSample "after-start-$($m.Restarts)" -Dump
}
$ctl = "$DataHome\engine-ctl.ps1"
@"
param([string]`$Action = 'start')
if (`$Action -eq 'restart' -and (Get-Command Invoke-MemRestart -ErrorAction SilentlyContinue)) { Invoke-MemRestart }
elseif (`$Action -eq 'restart') { Write-Host 'engine-ctl: no Invoke-MemRestart in scope'; & '$($global:ML.Exe)' stop; & '$($global:ML.Exe)' start }
else { & '$($global:ML.Exe)' `$Action }
"@ | Set-Content $ctl

Write-Host "== leg $Label, mode $mode, bundle $Bundle, runsc sha256 $((Get-FileHash "$Bundle\runsc.exe").Hash.Substring(0, 12))"
& $global:ML.Exe --version
& $global:ML.Exe start
if ($LASTEXITCODE -ne 0) { Write-Host "MEMLEG $Label start failed"; exit 1 }
# Images first, so the app check's first engine does not carry the pulls (the dev VM's store was warm).
foreach ($i in 'docker.io/library/eclipse-temurin:21-jdk', 'docker.io/library/postgres:16', 'docker.io/library/nginx:alpine', 'mirror.gcr.io/library/alpine:3.20') {
  $t = Get-Date; & $podman pull -q $i 2>&1 | Out-Null
  Write-Host ("pull {0}: exit {1}, {2:N0} s" -f $i, $LASTEXITCODE, ((Get-Date) - $t).TotalSeconds)
}
& $global:ML.Exe stop
& $global:ML.Exe start
Write-MemSample 'start' -Dump
& "$AppCheck\ci\app-check.ps1" -Podman $podman -EngineCtl $ctl -AppsDir "$AppCheck\tests\apps" 2>&1 | Tee-Object -FilePath "$Out\$Label-app.txt" |
  Where-Object { "$_" -match '^APP (TIME|FAIL|PASS)|^MEMLEG|engine-ctl' } | ForEach-Object { Write-Host "$_" }
$end = Get-Date
Write-MemSample 'after-check' -Dump
Start-Sleep -Seconds ([math]::Max(0, 60 - ((Get-Date) - $end).TotalSeconds))
Write-MemSample 'idle60'
Start-Sleep -Seconds ([math]::Max(0, 180 - ((Get-Date) - $end).TotalSeconds))
Write-MemSample 'idle180' -Dump -Free
& $global:ML.Exe stop
exit 0
