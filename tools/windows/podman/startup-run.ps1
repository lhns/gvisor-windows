# Start-up split of the engine (docs/results/1w-speed-table.md), as the standard CI user: wall time until the engine
# answers, and the first and second `podman run` of a python3 container (a first exec of python3 inside the sandbox),
# against the time the platform spent patching text (winstub scan and patch: the "winstub text:" counters of
# GVISOR_PROFSTATS, summed; the counters are only dumped at exit, so each round is one engine life).
# Run A starts the engine, pulls the python image and stops; run B also runs /bin/true and python3 twice in containers,
# so B minus A is the share of those runs. Three rounds each; "STARTUP" lines go to -Out\startup-<mode>.txt.
param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][ValidateSet('native', 'rewrite', 'rewrite-fxsave')][string]$Mode, [Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Continue'
$repo = (Resolve-Path "$PSScriptRoot\..\..\..").Path
$runsc = "$Root\bin\runsc.exe"
$podman = (Get-ChildItem "$Root\tools" -Recurse -Filter podman.exe | Select-Object -First 1).FullName
$py = 'mirror.gcr.io/library/python:3.12-alpine'
New-Item -ItemType Directory -Force $Out | Out-Null
$env:WINSTUB_FSMODE = if ($Mode -eq 'native') { 'native' } else { 'rewrite' }
if ($Mode -eq 'rewrite-fxsave') { $env:WINSTUB_FPMODE = 'fxsave' }
$env:GVISOR_PROFSTATS = '1'
function Patch($work) {
  $ms = 0.0; $n = 0; $all = @()
  foreach ($f in Get-ChildItem "$work\logs\engine-*.err" -ErrorAction SilentlyContinue) {
    foreach ($l in Get-Content $f) {
      if ($l -match '^PROFSTATS key winstub text: (.*?)\s+(\d+)\s+([\d.]+) ms$') { $ms += [double]$Matches[3]; $n += [int]$Matches[2]; $all += "    $($l.Trim())" }
    }
  }
  [pscustomobject]@{ Ms = $ms; Count = $n; Lines = $all }
}
function Secs($sb) { $t = Get-Date; & $sb | Out-Null; ((Get-Date) - $t).TotalSeconds }
function Run([string]$tag, [bool]$runs) {
  $work = "$Root\std\su-$Mode-$tag"
  $sw = [Diagnostics.Stopwatch]::StartNew()
  try { & "$repo\tools\windows\podman\start-engine.ps1" -Runsc $runsc -Work $work -Name ci -Image "$Root\podman.erofs" -Podman $podman -Quiet | Out-Null } catch { Write-Host "engine start failed: $_"; return $null }
  $r = @{ Start = $sw.Elapsed.TotalSeconds }
  $url = 'unix://' + ((Get-Content "$work\sock.path") -replace '^[A-Za-z]:', '' -replace '\\', '/')
  $r.Pull = Secs { & $podman --url $url pull -q $py }
  if ($runs) {
    $r.True = Secs { & $podman --url $url run --rm $py /bin/true }
    $r.Py1 = Secs { & $podman --url $url run --rm $py python3 -c pass }
    $r.Py2 = Secs { & $podman --url $url run --rm $py python3 -c pass }
  }
  & "$repo\tools\windows\podman\start-engine.ps1" -Action stop -Runsc $runsc -Work $work -Name ci | Out-Null
  $r.Patch = Patch $work
  $r
}
$med = { param($xs) ($xs | Sort-Object)[[int](($xs | Measure-Object).Count / 2)] }
$A = @(); $B = @()
for ($i = 1; $i -le 3; $i++) { $A += , (Run "A$i" $false); $B += , (Run "B$i" $true) }
$A = @($A | Where-Object { $_ }); $B = @($B | Where-Object { $_ })
if ($A.Count -lt 3 -or $B.Count -lt 3) { "STARTUP ${Mode}: runs failed (A $($A.Count), B $($B.Count))" | Tee-Object -Append "$Out\startup-$Mode.txt"; exit 0 }
$f = { param($x) '{0:N2}' -f $x }
$o = @(
  "STARTUP ${Mode} engine start until it answers: wall $(& $f (& $med ($A | ForEach-Object { $_.Start }))) s (median of 3)",
  "STARTUP ${Mode} pull of the python image: $(& $f (& $med ($A | ForEach-Object { $_.Pull }))) s",
  "STARTUP ${Mode} run A (start, pull, stop): patching $('{0:N0}' -f (& $med ($A | ForEach-Object { $_.Patch.Ms }))) ms in $(& $med ($A | ForEach-Object { $_.Patch.Count })) patched texts",
  "STARTUP ${Mode} podman run /bin/true: $(& $f (& $med ($B | ForEach-Object { $_.True }))) s; first python3: $(& $f (& $med ($B | ForEach-Object { $_.Py1 }))) s; second python3: $(& $f (& $med ($B | ForEach-Object { $_.Py2 }))) s",
  "STARTUP ${Mode} run B (A plus those three runs): patching $('{0:N0}' -f (& $med ($B | ForEach-Object { $_.Patch.Ms }))) ms in $(& $med ($B | ForEach-Object { $_.Patch.Count })) patched texts",
  "STARTUP ${Mode} counters of the last run B:"
) + $B[-1].Patch.Lines
$o | Tee-Object -Append "$Out\startup-$Mode.txt"
exit 0
