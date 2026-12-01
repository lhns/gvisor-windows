# Postgres start and durable writes, repeated (docs/results/3b-stage2-pg-start-fsync.md), as the standard CI user.
# 1. Engine in runsc.exe (as apps-run.ps1), pull postgres:16, then -Runs x pgstart.sh, each in a fresh container.
# 2. -Sets x (Windows flush set, container pg_test_fsync, Windows flush set), so both sides see the same disk moment.
#    A flush set: -Warm discarded then 200 x (write 8 KiB at offset 0 of a 16 MiB file, FileStream.Flush($true)), each
#    op timed; prints the mean and the median, p90 and max of the op times. Then one set
#    each of the variants of Win-Flush.
# Then 3 x cpu.sh (the CPU loop of results 2y).
# 3. -ProfRuns > 0: the engine restarts (image stays on disk, in-memory caches go) with GVISOR_PROFSTATS=1 and
#    RUNSC_CPUPROFILE, runs pgstart.sh that often with a memdump (memory and counters) after each, stops; the
#    final counters land in the engine's .err log.
# 4. The engine restarts once more with GVISOR_PROFSTATS=1 for synctrace.sh (1000 x write + fdatasync in place, the same
#    with fsync, 1000 appends + fdatasync).
# -Idle N: wait N s after the pull before the runs (does the first-run cost follow the time since the pull?);
# -ProfFirst 1: the first engine runs with GVISOR_PROFSTATS=1, so its memdumps give each run's counters
# (docs/results/3d-stage2-verdict.md).
# -IdleRelease S: RUNSC_IDLE_HEAP_RELEASE (0: off). After the runs, 30 s idle, then a memdump -free (idle30: the
# memory then and the floor; docs/results/3h-idle-memory.md).
# -TextCacheMB, -TextLightMB: the bounds of the patched-text cache (docs/results/3g-patch-cache.md).
# Lines "SPEED <label> <name> <v>..." go to -Out\speed-<label>.txt; "AT <label> <what> <utc time>" mark each step.
param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][ValidateSet('native', 'rewrite', 'rewrite-fxsave')][string]$Mode,
  [Parameter(Mandatory)][string]$Out, [string]$Label = '', [int]$Runs = 7, [int]$Sets = 5, [int]$Warm = 20, [int]$ProfRuns = 7,
  [int]$Idle = 0, [int]$ProfFirst = 0, [string]$IdleRelease = '', [int]$TextCacheMB = 0, [int]$TextLightMB = 0)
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
if ($IdleRelease) { $env:RUNSC_IDLE_HEAP_RELEASE = $IdleRelease }
if ($TextCacheMB) { $env:WINSTUB_TEXTCACHE_MB = "$TextCacheMB" }
if ($TextLightMB) { $env:WINSTUB_TEXTLIGHT_MB = "$TextLightMB" }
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
  if ($Wall) { Add "${sc}_wall" (((Get-Date) - $t).TotalSeconds.ToString('F2', [cultureinfo]::InvariantCulture)) }
  foreach ($l in $o) { if ("$l" -match '^RESULT (\S+) (\S+)$') { Add $Matches[1] $Matches[2] } else { Write-Host "[$sc] $l" } }
}
. "$PSScriptRoot/winflush.ps1"   # Win-Flush: one flush set (uses $work, $Warm, Add)

# memdump after each run: memory and the counters so far (consecutive dumps give each run's counts).
function Mem-Dump($n) { & $Runsc memdump podman-ci "$Out\mem-$Label-$n" 2>&1 | ForEach-Object { Write-Host "memdump: $_" } }
$env:RUNSC_MEM_DUMP = '1'   # memdump only acts when called (Mem-Dump)
if ($ProfFirst) { $env:GVISOR_PROFSTATS = '1' }
try { Engine start } catch { Write-Host "engine start failed: $_"; exit 1 }
Remove-Item Env:RUNSC_MEM_DUMP, Env:GVISOR_PROFSTATS -ErrorAction SilentlyContinue
$url = 'unix://' + ((Get-Content "$work\sock.path") -replace '^[A-Za-z]:', '' -replace '\\', '/')
$py = 'docker.io/library/python:3.12-slim'
foreach ($i in $img, $py) {
  $t = Get-Date; & $podman --url $url pull -q $i 2>&1 | Out-Null
  Write-Host ("pull {0}: exit {1}, {2:N0} s" -f $i, $LASTEXITCODE, ((Get-Date) - $t).TotalSeconds)
}
if ($Idle -gt 0) { At 'idle'; Start-Sleep -Seconds $Idle }
At 'runs'
Mem-Dump main0; for ($i = 1; $i -le $Runs; $i++) { Run-App pgstart -Wall; Mem-Dump main$i }
Start-Sleep 30; & $Runsc memdump -free podman-ci "$Out\mem-$Label-idle30" 2>&1 | ForEach-Object { Write-Host "memdump: $_" }
Flush-All
for ($i = 1; $i -le $Sets; $i++) {
  At "set$i"; Win-Flush; Run-App fsync; Win-Flush; foreach ($h in "mt", "ds", "mtds", "oc", "ocmt", "ap") { Win-Flush $h }
}
At 'cpu'; for ($i = 1; $i -le 3; $i++) { Run-App cpu -image $py }
Flush-All
function Profiled($name, $cpu, $body) {
  Engine stop
  $env:GVISOR_PROFSTATS = '1'; $env:RUNSC_MEM_DUMP = '1'; if ($cpu) { $env:RUNSC_CPUPROFILE = "$Out\cpu-$Label.pprof" }
  try { Engine start } catch { Write-Host "profiled engine start failed: $_"; exit 1 }
  Remove-Item Env:GVISOR_PROFSTATS, Env:RUNSC_MEM_DUMP, Env:RUNSC_CPUPROFILE -ErrorAction SilentlyContinue
  At $name; $script:pre = "${name}_"; & $body; Flush-All; $script:pre = ''
}
if ($ProfRuns -gt 0) { Profiled 'prof' $true { Mem-Dump 0; for ($i = 1; $i -le $ProfRuns; $i++) { Run-App pgstart -Wall; Mem-Dump $i } } }
# The host calls behind guest fdatasync and fsync: an engine of its own, so its counters hold little else.
Profiled 'trace' $false { Run-App synctrace }
& $podman --url $url volume rm -f pgvol 2>&1 | Out-Null
Engine stop | Out-Null
exit 0
