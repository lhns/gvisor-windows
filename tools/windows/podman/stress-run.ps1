# Engine hang hunt (docs/results/3e-engine-hang.md), as the standard CI user: the patterns of the two hangs seen
# after 45b330f1a, looped until -Minutes are up or -MaxHangs hangs were seen. Each cycle starts a fresh engine
# (runsc.exe, start-engine.ps1 -Quiet, as pgstart-run.ps1); the cycle kinds are listed at $kinds below. The client
# alternates between podman over the unix socket and docker.exe over the pipe (the podman-portable hang).
# A `run --rm alpine echo ok` that takes longer than -Timeout s is a hang: two `runsc memdump -stacks` dumps
# (goroutines and the winstub state with each address space's last debug event) 20 s apart, a version call over
# each transport, then the engine is stopped and the next cycle starts.
# Lines "STRESS <label> ..." go to -Out\stress-<label>.txt: one per run and a final total. Exit 1 on a hang or when no
# run gave ok.
param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][ValidateSet('native', 'rewrite', 'rewrite-fxsave')][string]$Mode,
  [Parameter(Mandatory)][string]$Out, [string]$Label = '', [int]$Minutes = 140, [int]$Burst = 3, [int]$Idles = 2,
  [int]$IdleMin = 60, [int]$IdleMax = 120, [int]$Timeout = 180, [int]$MaxHangs = 3, [string]$Tripwire = '')
$ErrorActionPreference = 'Continue'
$repo = (Resolve-Path "$PSScriptRoot\..\..\..").Path
if (-not $Label) { $Label = $Mode }
$Runsc = "$Root\bin\runsc.exe"
$podman = (Get-ChildItem "$Root\tools" -Recurse -Filter podman.exe | Select-Object -First 1).FullName
$docker = (Get-Command docker.exe -ErrorAction SilentlyContinue).Source
$work = "$Root\std\stress-$Label"
$img = 'mirror.gcr.io/library/alpine:3.20'
New-Item -ItemType Directory -Force $Out, "$Out\stress-$Label" | Out-Null
$env:WINSTUB_FSMODE = if ($Mode -eq 'native') { 'native' } else { 'rewrite' }
if ($Mode -eq 'rewrite-fxsave') { $env:WINSTUB_FPMODE = 'fxsave' }
# -Tripwire sets WINSTUB_TRIPWIRE here: run-as-standard-user -Environment would hand over the admin's environment.
if ($Tripwire) { $env:WINSTUB_TRIPWIRE = $Tripwire }
$env:RUNSC_MEM_DUMP = '1'   # memdump -stacks needs it in the sandbox's environment
$log = "$Out\stress-$Label.txt"
function Say($s) { "STRESS $Label $s" | Tee-Object -Append $log | Out-Host }   # (not function output: Run-One returns a bool)
function Engine($action) { & "$repo\tools\windows\podman\start-engine.ps1" -Action $action -Runsc $Runsc -Work $work -Name ci -Image "$Root\podman.erofs" -Podman $podman -Quiet }
"WINSTUB_TRIPWIRE=$env:WINSTUB_TRIPWIRE mode $Mode docker $docker" | Tee-Object -Append $log

# Runs exe with args and a time limit; returns @{ exit; secs; out } (exit 'HANG' after the limit, the process left running).
function Timed($exe, [string[]]$a, $limit, $tag) {
  $o = "$Out\stress-$Label\$tag.out"
  $p = Start-Process -FilePath $exe -ArgumentList $a -PassThru -WindowStyle Hidden -RedirectStandardOutput $o -RedirectStandardError "$o.err"
  $null = $p.Handle   # (keeps the exit code readable)
  $t = Get-Date
  $done = $p.WaitForExit($limit * 1000)
  $r = @{ secs = ((Get-Date) - $t).TotalSeconds; proc = $p }
  $r.exit = if ($done) { $p.ExitCode } else { 'HANG' }
  $r.out = ((Get-Content $o, "$o.err" -ErrorAction SilentlyContinue) -join ' | ')
  $r
}
function Dump($tag) {
  $d = Timed $Runsc @('memdump', '-stacks', 'podman-ci', "$Out\stress-$Label\$tag") 120 "$tag-memdump"
  Say "dump $tag exit $($d.exit) $([int]$d.secs) s $($d.out)"
  if ($d.exit -eq 'HANG') { $d.proc.Kill() }
}

$deadline = (Get-Date).AddMinutes($Minutes)
$runs = 0; $okRuns = 0; $hangs = 0; $idleRuns = 0; $firstRuns = 0; $cycle = 0; $fails = 0
# One run of the alpine container; $before: the idle wait before it, $first: the engine's first run.
function Run-One($cycle, $kind, $before, $first) {
  $script:runs++
  $useDocker = $docker -and ($script:runs % 2 -eq 0)
  if ($useDocker) {
    $env:DOCKER_HOST = 'npipe:////./pipe/podman-ci'
    $r = Timed $docker @('run', '--rm', $img, 'echo', 'ok') $Timeout "run$($script:runs)"
    Remove-Item Env:DOCKER_HOST
  } else {
    $r = Timed $podman @('--url', $url, 'run', '--rm', $img, 'echo', 'ok') $Timeout "run$($script:runs)"
  }
  $cl = if ($useDocker) { 'docker' } else { 'podman' }
  if ($before -gt 0) { $script:idleRuns++ }
  if ($first) { $script:firstRuns++ }
  $res = if ($r.exit -eq 'HANG') { 'HANG' } elseif ($r.exit -eq 0 -and $r.out -match '\bok\b') { 'ok' } else { "fail($($r.exit))" }
  Say ("run $($script:runs) cycle $cycle $kind client $cl first $first idle-before $before secs {0:N1} $res" -f $r.secs)
  if ($res -eq 'ok') { $script:okRuns++ } else { Write-Host "  output: $($r.out)" }
  if ($res -ne 'HANG') { return $true }
  $script:hangs++; $h = $script:hangs
  # The first dump counts: DumpState suspends every stub thread for a moment.
  Dump "hang$h-a"; Start-Sleep -Seconds 20; Dump "hang$h-b"
  $pv = Timed $podman @('--url', $url, 'version') 60 "hang$h-podman-version"; Say "hang ${h}: podman version over the socket: exit $($pv.exit)"
  $dv = $null
  if ($docker) {
    $env:DOCKER_HOST = 'npipe:////./pipe/podman-ci'
    $dv = Timed $docker @('version') 60 "hang$h-docker-version"; Say "hang ${h}: docker version over the pipe: exit $($dv.exit)"
    Remove-Item Env:DOCKER_HOST
  }
  foreach ($x in $r, $pv, $dv) { if ($x -and $x.exit -eq 'HANG') { $x.proc.Kill() } }
  return $false
}

# Cycle kinds, in turn: pull (fresh store, the pgstart round: pulls, a memdump, an idle wait, then the first run),
# quick (start, a burst, stop: the podman-portable hang came seconds after a start), idle (bursts between idle waits).
$kinds = 'pull', 'quick', 'idle', 'quick'
while ((Get-Date) -lt $deadline -and $hangs -lt $MaxHangs) {
  $kind = $kinds[$cycle % $kinds.Count]; $cycle++
  if ($kind -eq 'pull') { Remove-Item -Recurse -Force "$work\storage" -ErrorAction SilentlyContinue }
  # A pull cycle's engine writes its goroutines and winstub state at 600 s of uptime, hung or not (a hang may
  # block the control pipe that memdump -stacks uses).
  if ($kind -eq 'pull') { $env:RUNSC_HANG_DUMP = "$Out\stress-$Label\engine-c$cycle-600s.txt:600" }
  try { Engine start } catch { Remove-Item Env:RUNSC_HANG_DUMP -ErrorAction SilentlyContinue; Say "cycle $cycle engine start failed: $_"; Engine stop; $fails++; if ($fails -gt 5) { break }; continue }
  Remove-Item Env:RUNSC_HANG_DUMP -ErrorAction SilentlyContinue
  $url = 'unix://' + ((Get-Content "$work\sock.path") -replace '^[A-Za-z]:', '' -replace '\\', '/')
  $first = $true; $ok = $true
  if ($kind -eq 'pull') {
    foreach ($i in $img, 'mirror.gcr.io/library/postgres:16', 'mirror.gcr.io/library/python:3.12-slim') {
      $t = Get-Date; & $podman --url $url pull -q $i 2>&1 | Out-Null
      Write-Host ("pull {0}: exit {1}, {2:N0} s" -f $i, $LASTEXITCODE, ((Get-Date) - $t).TotalSeconds)
    }
    $idle = Get-Random -Minimum $IdleMin -Maximum ($IdleMax + 1); Start-Sleep -Seconds $idle
    # The memdump client did not return in both rewrite legs of run 46594934037 (the files were written): it gets a
    # time limit, and its own goroutines are written after 60 s (RUNSC_HANG_DUMP of the client).
    $env:RUNSC_HANG_DUMP = "$Out\stress-$Label\memdump-client-c$cycle.txt:60"
    $m = Timed $Runsc @('memdump', 'podman-ci', "$Out\stress-$Label\mem-$cycle") 120 "mem-$cycle"
    Remove-Item Env:RUNSC_HANG_DUMP
    Say ("cycle $cycle memdump exit $($m.exit) secs {0:N1}" -f $m.secs)
    if ($m.exit -eq 'HANG') {
      $hangs++; $ok = $false
      Dump "hang$hangs-memdump-a"
      $pv = Timed $podman @('--url', $url, 'version') 60 "hang$hangs-podman-version"; Say "hang ${hangs}: podman version over the socket: exit $($pv.exit)"
      # The engine writes its own goroutines at 600 s of uptime (RUNSC_HANG_DUMP set for pull cycles).
      $ef = "$Out\stress-$Label\engine-c$cycle-600s.txt"
      for ($w = 0; $w -lt 70 -and -not (Test-Path $ef); $w++) { Start-Sleep -Seconds 10 }
      Start-Sleep -Seconds 5
      Say "hang ${hangs}: engine dump present: $(Test-Path $ef)"
      foreach ($x in $m, $pv) { if ($x.exit -eq 'HANG') { $x.proc.Kill() } }
    } else {
      $ok = Run-One $cycle $kind $idle $true; $first = $false
    }
  }
  $phases = if ($kind -eq 'idle') { $Idles + 1 } else { 1 }
  for ($phase = 0; $phase -lt $phases -and $ok -and (Get-Date) -lt $deadline; $phase++) {
    $idle = 0
    if ($phase -gt 0) { $idle = Get-Random -Minimum $IdleMin -Maximum ($IdleMax + 1); Start-Sleep -Seconds $idle }
    for ($b = 0; $b -lt $Burst -and $ok; $b++) {
      $ok = Run-One $cycle $kind $(if ($b -eq 0) { $idle } else { 0 }) $first; $first = $false
    }
  }
  Engine stop
}
Say "total runs $runs ok $okRuns hangs $hangs idle-runs $idleRuns first-runs $firstRuns cycles $cycle engine-start-failures $fails"
Remove-Item -Recurse -Force "$work\storage" -ErrorAction SilentlyContinue
# A gate: any hang, or no run that gave ok (runs that all fail fast would hide a hang), fails the job.
if ($hangs -gt 0 -or $okRuns -eq 0) { exit 1 }
exit 0
