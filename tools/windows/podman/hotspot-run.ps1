# Where one `podman run --rm alpine true` spends its time (docs/results/3zf-run-hotspot.md), as the standard CI user, one
# engine session per call, GVISOR_PROFSTATS on (the counters land in the engine's .err when it stops):
#  -Kind strace: runsc --strace of the sync syscalls (debug logs on); a warm-up run, then 3 measured runs, 3 s apart, for
#    tools/windows/bench/hotspot-table.py (which splits them by time: the sizes in hotspot-<label>.frames are stale on Windows).
#  -Kind cache: -N timed runs (WINSTUB_TEXTCACHE_MB and the like from -Extra) and the peak working set of runsc.exe.
#  -Kind phase: -N timed runs, -N of create / start -a / rm timed apart, one --log-level=debug run with each line's arrival
#    time, and the engine's events of one run with their nanosecond times.
# Lines "HOTSPOT <label> <name> <values>" go to -Out\hotspot-<label>.txt; the logs are copied to -Out\logs-<label>.
param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][ValidateSet('native', 'rewrite', 'rewrite-fxsave')][string]$Mode,
  [Parameter(Mandatory)][ValidateSet('strace', 'cache', 'phase')][string]$Kind, [Parameter(Mandatory)][string]$Out,
  [string]$Label = '', [string]$Extra = '', [int]$N = 10)
$ErrorActionPreference = 'Continue'
. "$PSScriptRoot\lib.ps1"   # Find-Podman, Engine-Url, Set-Leg
if (-not $Label) { $Label = "$Kind-$Mode" }
$repo = (Resolve-Path "$PSScriptRoot\..\..\..").Path
$runsc = "$Root\bin\runsc.exe"
$podman = Find-Podman $Root
$work = "$Root\std\hot-$Label"
New-Item -ItemType Directory -Force $Out | Out-Null
$res = "$Out\hotspot-$Label.txt"
function Emit([string]$name, $v) { "HOTSPOT $Label $name $v" | Tee-Object -Append $res }
Set-Leg $Mode
$env:GVISOR_PROFSTATS = '1'
$env:RUNSC_EXTRA_FLAGS = ''
foreach ($kv in ($Extra -split '\+' | Where-Object { $_ })) { $k, $v = $kv -split '=', 2; Set-Item "Env:$k" $v; Write-Host "env $k=$v" }
$quiet = $true
if ($Kind -eq 'strace') {
  # Every sync syscall the guest can make (fd-typed: the strace line carries the file's path).
  $env:RUNSC_EXTRA_FLAGS = '--strace --strace-syscalls=fsync,fdatasync,sync_file_range,syncfs,sync,msync'
  $quiet = $false
}
$img = 'mirror.gcr.io/library/alpine:3.20'
# The system's committed bytes before the engine (KB; the patched text in sections is not in runsc's private bytes).
function Committed { $o = Get-CimInstance Win32_OperatingSystem; $o.TotalVirtualMemorySize - $o.FreeVirtualMemory }
$commit0 = Committed
$sw = [Diagnostics.Stopwatch]::StartNew()
try { & "$repo\tools\windows\podman\start-engine.ps1" -Runsc $runsc -Work $work -Name ci -Image "$Root\podman.erofs" -Podman $podman -Quiet:$quiet } catch { Write-Host "engine start failed: $_"; exit 1 }
Emit 'engine_start_s' $sw.Elapsed.TotalSeconds.ToString('F2', [cultureinfo]::InvariantCulture)
$url = Engine-Url $work
& $podman --url $url pull -q $img | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Host "pull of $img failed"; exit 1 }
function Sec([Diagnostics.Stopwatch]$s) { $s.Elapsed.TotalSeconds.ToString('F3', [cultureinfo]::InvariantCulture) }
function Run-Timed([string[]]$a) { $s = [Diagnostics.Stopwatch]::StartNew(); & $podman --url $url @a 2>&1 | Out-Null; $rc = $LASTEXITCODE; if ($rc -ne 0) { 'fail' } else { Sec $s } }
# Byte size of each log file: run i's records are the bytes between two of these snapshots.
function Sizes { (Get-ChildItem "$work\logs" -File | ForEach-Object { "$($_.Name)=$($_.Length)" }) -join ',' }

Run-Timed @('run', '--rm', $img, 'true') | ForEach-Object { Emit 'warmup_s' $_ }
switch ($Kind) {
  'strace' {
    Start-Sleep -Seconds 3   # (the exit command of the warm-up container, podman container cleanup, ends after the client returns)
    $frames = @("before $(Sizes)")
    for ($i = 1; $i -le 3; $i++) {
      Emit "run${i}_s" (Run-Timed @('run', '--rm', $img, 'true'))
      Start-Sleep -Seconds 3
      $frames += "after$i $(Sizes)"
    }
    $frames | Set-Content "$Out\hotspot-$Label.frames"
  }
  'cache' {
    $t = @(); for ($i = 0; $i -lt $N; $i++) { $t += Run-Timed @('run', '--rm', $img, 'true') }
    Emit 'run_s' ($t -join ' ')
    $p = Get-Process runsc -ErrorAction SilentlyContinue
    Emit 'runsc_peak_ws_mb' (($p | ForEach-Object { [math]::Round($_.PeakWorkingSet64 / 1MB) }) -join ' ')
    Emit 'runsc_private_mb' (($p | ForEach-Object { [math]::Round($_.PrivateMemorySize64 / 1MB) }) -join ' ')
    Emit 'committed_delta_mb' ([math]::Round(((Committed) - $commit0) / 1KB))
  }
  'phase' {
    $t = @(); for ($i = 0; $i -lt $N; $i++) { $t += Run-Timed @('run', '--rm', $img, 'true') }
    Emit 'run_s' ($t -join ' ')
    $c = @(); $s = @(); $r = @()
    for ($i = 0; $i -lt $N; $i++) {
      $sw = [Diagnostics.Stopwatch]::StartNew(); $id = & $podman --url $url create $img true 2>$null; $c += Sec $sw
      $sw.Restart(); & $podman --url $url start -a $id 2>&1 | Out-Null; $s += Sec $sw
      $sw.Restart(); & $podman --url $url rm $id 2>&1 | Out-Null; $r += Sec $sw
    }
    Emit 'create_s' ($c -join ' '); Emit 'start_attach_s' ($s -join ' '); Emit 'rm_s' ($r -join ' ')
    $since = [DateTimeOffset]::UtcNow.AddSeconds(-1).ToUnixTimeSeconds()
    $sw = [Diagnostics.Stopwatch]::StartNew()
    & $podman --log-level=debug --url $url run --rm $img true 2>&1 | ForEach-Object { '{0,8:F3} {1}' -f $sw.Elapsed.TotalSeconds, $_ } | Set-Content "$Out\hotspot-$Label-debug.txt"
    Emit 'debug_run_s' (Sec $sw)
    Start-Sleep -Seconds 3
    & $podman --url $url events --stream=false --since $since --format '{{.TimeNano}} {{.Type}} {{.Status}}' 2>&1 | Set-Content "$Out\hotspot-$Label-events.txt"
  }
}
& "$repo\tools\windows\podman\start-engine.ps1" -Action stop -Runsc $runsc -Work $work -Name ci | Out-Null
New-Item -ItemType Directory -Force "$Out\logs-$Label" | Out-Null
Copy-Item "$work\logs\*" "$Out\logs-$Label\" -Recurse -ErrorAction SilentlyContinue
# The counters of this session (and the strace frames' totals) for the table.
Get-ChildItem "$work\logs\engine-*.err" | ForEach-Object { Select-String -Path $_.FullName -Pattern '^PROFSTATS' | ForEach-Object { $_.Line } } |
  Set-Content "$Out\hotspot-$Label.profstats"
exit 0
