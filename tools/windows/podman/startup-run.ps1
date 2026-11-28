# Start-up split of the engine (docs/results/1w-speed-table.md), as the standard CI user: wall time until the engine
# answers, and the first and second `runsc exec python3` in it, against the time the platform spent patching text
# (winstub scan and patch: the "winstub text:" counters of GVISOR_PROFSTATS, summed). Run A starts and stops the engine,
# run B also execs python3 twice, so B minus A is the exec's share. Three rounds; "STARTUP" lines go to -Out\startup-<mode>.txt.
param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][ValidateSet('native', 'rewrite', 'rewrite-fxsave')][string]$Mode, [Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Continue'
$repo = (Resolve-Path "$PSScriptRoot\..\..\..").Path
$runsc = "$Root\bin\runsc.exe"
$podman = (Get-ChildItem "$Root\tools" -Recurse -Filter podman.exe | Select-Object -First 1).FullName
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
function Run([string]$tag, [bool]$exec) {
  $work = "$Root\std\su-$Mode-$tag"
  $sw = [Diagnostics.Stopwatch]::StartNew()
  try { & "$repo\tools\windows\podman\start-engine.ps1" -Runsc $runsc -Work $work -Name ci -Image "$Root\podman.erofs" -Podman $podman -Quiet | Out-Null } catch { Write-Host "engine start failed: $_"; return $null }
  $r = @{ Start = $sw.Elapsed.TotalSeconds }
  if ($exec) {
    foreach ($k in 'Exec1', 'Exec2') {
      $sw.Restart(); & $runsc exec podman-ci /usr/bin/python3 -c pass 2>&1 | Out-Null; $r[$k] = $sw.Elapsed.TotalSeconds
    }
  }
  & "$repo\tools\windows\podman\start-engine.ps1" -Action stop -Runsc $runsc -Work $work -Name ci
  $r.Patch = Patch $work
  $r
}
$A = @(); $B = @()
for ($i = 1; $i -le 3; $i++) { $A += , (Run "A$i" $false); $B += , (Run "B$i" $true) }
$A = $A | Where-Object { $_ }; $B = $B | Where-Object { $_ }
if ($A.Count -lt 3 -or $B.Count -lt 3) { "STARTUP ${Mode}: runs failed (A $($A.Count), B $($B.Count))" | Tee-Object -Append "$Out\startup-$Mode.txt"; exit 0 }
$med = { param($xs) ($xs | Sort-Object)[1] }
$o = @(
  "STARTUP $Mode engine start (answers): wall $('{0:N2}' -f (& $med ($A | ForEach-Object { $_.Start }))) s median, patching $('{0:N0}' -f (& $med ($A | ForEach-Object { $_.Patch.Ms }))) ms in $(& $med ($A | ForEach-Object { $_.Patch.Count })) patched texts",
  "STARTUP $Mode first python3 exec: wall $('{0:N2}' -f (& $med ($B | ForEach-Object { $_.Exec1 }))) s median; second exec $('{0:N2}' -f (& $med ($B | ForEach-Object { $_.Exec2 }))) s",
  "STARTUP $Mode run B (start plus two python3 execs): patching $('{0:N0}' -f (& $med ($B | ForEach-Object { $_.Patch.Ms }))) ms in $(& $med ($B | ForEach-Object { $_.Patch.Count })) patched texts, start wall $('{0:N2}' -f (& $med ($B | ForEach-Object { $_.Start }))) s"
)
$o += "STARTUP $Mode counters of the last run B:"; $o += $B[-1].Patch.Lines
$o | Tee-Object -Append "$Out\startup-$Mode.txt"
exit 0
