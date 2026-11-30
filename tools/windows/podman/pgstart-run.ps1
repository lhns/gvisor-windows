# Postgres start and durable writes, repeated (docs/results/3b-stage2-pg-start-fsync.md), as the standard CI user.
# 1. Engine in runsc.exe (as apps-run.ps1), pull postgres:16, then -Runs x pgstart.sh, each in a fresh container.
# 2. -Sets x (Windows flush set, container pg_test_fsync, Windows flush set), so both sides see the same disk moment.
#    A flush set: -Warm discarded then 200 x (write 8 KiB at offset 0 of a 16 MiB file, FileStream.Flush($true)), each
#    op timed; prints the mean and the median, p90 and max of the op times. Then one set that also sets the write time
#    before each flush, as the Sentry does on every write to a cache=watched mount (winhost noteOwnWrite).
# Then 3 x cpu.sh (the CPU loop of results 2y).
# 3. -ProfRuns > 0: the engine restarts (image stays on disk, in-memory caches go) with GVISOR_PROFSTATS=1 and
#    RUNSC_CPUPROFILE, runs pgstart.sh that often, stops; the counters land in the engine's .err log.
# Lines "SPEED <label> <name> <v>..." go to -Out\speed-<label>.txt; "AT <label> <what> <utc time>" mark each step.
param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][ValidateSet('native', 'rewrite', 'rewrite-fxsave')][string]$Mode,
  [Parameter(Mandatory)][string]$Out, [string]$Label = '', [int]$Runs = 7, [int]$Sets = 5, [int]$Warm = 20, [int]$ProfRuns = 3)
$ErrorActionPreference = 'Continue'
$repo = (Resolve-Path "$PSScriptRoot\..\..\..").Path
if (-not $Label) { $Label = $Mode }
$Runsc = "$Root\bin\runsc.exe"
$podman = (Get-ChildItem "$Root\tools" -Recurse -Filter podman.exe | Select-Object -First 1).FullName
$work = "$Root\std\pg-$Label"
$img = 'docker.io/library/postgres:16'
New-Item -ItemType Directory -Force $Out | Out-Null
$env:WINSTUB_FSMODE = if ($Mode -eq 'native') { 'native' } else { 'rewrite' }
if ($Mode -eq 'rewrite-fxsave') { $env:WINSTUB_FPMODE = 'fxsave' }
function At($what) { "AT $Label $what $((Get-Date).ToUniversalTime().ToString('HH:mm:ss.fff'))" | Tee-Object -Append "$Out\speed-$Label.txt" }
function Engine($action) { & "$repo\tools\windows\podman\start-engine.ps1" -Action $action -Runsc $Runsc -Work $work -Name ci -Image "$Root\podman.erofs" -Podman $podman -Quiet }
function Lf($p) { [IO.File]::ReadAllText($p) -replace "`r`n", "`n" }
$vals = [ordered]@{}; $pre = ''
function Add($n, $v) { $n = "$pre$n"; if (-not $vals.Contains($n)) { $vals[$n] = @() }; $vals[$n] += $v }
function Flush-All { foreach ($k in $vals.Keys) { "SPEED $Label $k $($vals[$k] -join ' ')" | Tee-Object -Append "$Out\speed-$Label.txt" }; $vals.Clear() }
function Run-App($sc, [switch]$Wall, $image = $img) {
  $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((Lf "$repo\tools\windows\bench\apps\lib.sh") + (Lf "$repo\tools\windows\bench\apps\$sc.sh")))
  $t = Get-Date
  $o = & $podman --url $url run --rm -v pgvol:/pgdata -e "APP_SH=$b64" $image sh -c 'printf %s $APP_SH | base64 -d | sh' 2>&1
  if ($Wall) { Add "${sc}_wall" ('{0:N2}' -f ((Get-Date) - $t).TotalSeconds) }
  foreach ($l in $o) { if ("$l" -match '^RESULT (\S+) (\S+)$') { Add $Matches[1] $Matches[2] } else { Write-Host "[$sc] $l" } }
}
function Win-Flush([switch]$Mtime) {
  $p = "$work\storage\flush-test.tmp"; $buf = New-Object byte[] 8192; $k = if ($Mtime) { 'win_flushmt' } else { 'win_flush' }
  $fs = [IO.FileStream]::new($p, 'Create', 'ReadWrite', 'None', 8192); $fs.SetLength(16MB); $fs.Flush($true)
  $ms = New-Object double[] 200; $sw = [Diagnostics.Stopwatch]::new()
  for ($n = -$Warm; $n -lt 200; $n++) {
    $sw.Restart(); $fs.Position = 0; $fs.Write($buf, 0, 8192); if ($Mtime) { $fs.Flush(); [IO.File]::SetLastWriteTimeUtc($fs.SafeFileHandle, [DateTime]::UtcNow) }; $fs.Flush($true); $sw.Stop()
    if ($n -ge 0) { $ms[$n] = $sw.Elapsed.TotalMilliseconds }
  }
  $fs.Dispose(); Remove-Item $p -Force
  $s = $ms | Sort-Object
  Add "${k}_ms" ('{0:N3}' -f (($ms | Measure-Object -Sum).Sum / 200))
  Add "${k}_p50" ('{0:N3}' -f $s[99]); Add "${k}_p90" ('{0:N3}' -f $s[179]); Add "${k}_max" ('{0:N3}' -f $s[199])
}

try { Engine start } catch { Write-Host "engine start failed: $_"; exit 1 }
$url = 'unix://' + ((Get-Content "$work\sock.path") -replace '^[A-Za-z]:', '' -replace '\\', '/')
$py = 'docker.io/library/python:3.12-slim'
foreach ($i in $img, $py) {
  $t = Get-Date; & $podman --url $url pull -q $i 2>&1 | Out-Null
  Write-Host ("pull {0}: exit {1}, {2:N0} s" -f $i, $LASTEXITCODE, ((Get-Date) - $t).TotalSeconds)
}
At 'runs'
for ($i = 1; $i -le $Runs; $i++) { Run-App pgstart -Wall }
Flush-All
for ($i = 1; $i -le $Sets; $i++) {
  At "set$i"; Win-Flush; Run-App fsync; Win-Flush; Win-Flush -Mtime
}
At 'cpu'; for ($i = 1; $i -le 3; $i++) { Run-App cpu -image $py }
Flush-All
if ($ProfRuns -gt 0) {
  Engine stop
  $env:GVISOR_PROFSTATS = '1'; $env:RUNSC_CPUPROFILE = "$Out\cpu-$Label.pprof"
  try { Engine start } catch { Write-Host "profiled engine start failed: $_"; exit 1 }
  Remove-Item Env:GVISOR_PROFSTATS, Env:RUNSC_CPUPROFILE
  At 'prof'; $pre = 'prof_'
  for ($i = 1; $i -le $ProfRuns; $i++) { Run-App pgstart -Wall }
  Flush-All
}
& $podman --url $url volume rm -f pgvol 2>&1 | Out-Null
Engine stop | Out-Null
exit 0
