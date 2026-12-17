# Windows half of the app speed table (docs/results/1z-app-speed.md), as the standard CI user: starts the engine in
# runsc.exe (erofs root) and runs the app scripts of tools/windows/bench/apps through it, three times each in a fresh
# container (the Linux twin is tools/windows/bench/apps-driver.sh). Mode 'default' leaves WINSTUB_FSMODE unset, as
# podman-portable does (native where the CPU has FSGSBASE); label v030 uses the v0.3.0 release asset.
# Appends "SPEED <label> <name> <v1> <v2> <v3>" lines to -Out\speed-<label>.txt; a failed command counts as "fail".
param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][ValidateSet('native', 'rewrite', 'rewrite-fxsave', 'default')][string]$Mode,
  [Parameter(Mandatory)][string]$Out, [string]$Label = '', [string]$Extra = '', [string]$Runsc = '')
$ErrorActionPreference = 'Continue'
. "$PSScriptRoot\lib.ps1"   # Find-Podman, Engine-Url, Set-Leg
# -Extra K=V+K=V: environment for this run. Set here, not through run-as-standard-user -Environment: touching
# ProcessStartInfo.Environment hands the runner's own environment (its LOCALAPPDATA) to the standard user, and
# runsc then exits 128 (run 46493300241). Applied after Set-Leg, which resets WINSTUB_SANDBOX.
$repo = (Resolve-Path "$PSScriptRoot\..\..\..").Path
if (-not $Label) { $Label = $Mode }
# -Runsc +PATH: another runsc.exe (the + keeps an empty value an argument); label v030: the release asset
$Runsc = $Runsc.TrimStart('+')
if (-not $Runsc) { $Runsc = if ($Label -eq 'v030') { "$Root\v030\runsc.exe" } else { "$Root\bin\runsc.exe" } }
$podman = Find-Podman $Root
$work = "$Root\std\apps-$Label"
New-Item -ItemType Directory -Force $Out | Out-Null
if ($Mode -ne 'default') { Set-Leg $Mode }
foreach ($kv in ($Extra -split '\+' | Where-Object { $_ })) { $k, $v = $kv -split '=', 2; Set-Item "Env:$k" $v; Write-Host "env $k=$v" }
try { & "$repo\tools\windows\podman\start-engine.ps1" -Runsc $Runsc -Work $work -Name ci -Image "$Root\podman.erofs" -Podman $podman -Quiet } catch { Write-Host "engine start failed: $_"; exit 1 }
$url = Engine-Url $work
function Lf($p) { [IO.File]::ReadAllText($p) -replace "`r`n", "`n" }   # the checkout has CRLF line ends; sh needs LF
$apps = (Lf "$repo\tools\windows\bench\apps\set.txt") -split "`n" | Where-Object { $_.Trim() } | ForEach-Object { $a = $_ -split ' '; [pscustomobject]@{ Sc = $a[0]; Img = $a[1]; Extra = @($a | Select-Object -Skip 2) } }
if ($env:APPSPEED_APPS) { $only = $env:APPSPEED_APPS -split '/'; $apps = @($apps | Where-Object { $only -contains $_.Sc }) }   # a subset, e.g. python/pgsteady
foreach ($a in $apps) {
  $t = Get-Date; & $podman --url $url pull -q $a.Img 2>&1 | Out-Null
  Write-Host ("pull {0}: exit {1}, {2:N0} s (not timed in the table)" -f $a.Img, $LASTEXITCODE, ((Get-Date) - $t).TotalSeconds)
}
$vals = [ordered]@{}
function Add($n, $v) { if (-not $vals.Contains($n)) { $vals[$n] = @() }; $vals[$n] += $v }
# fsync.sh runs between two Windows flush sets on the disk of the engine's volumes ($work\storage is
# /var/lib/containers), so both sides see the same disk moment (results 3b; apps-table.py divides by their mean).
$Warm = 20; . "$PSScriptRoot/winflush.ps1"
foreach ($a in $apps) {
  $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((Lf "$repo\tools\windows\bench\apps\lib.sh") + (Lf "$repo\tools\windows\bench\apps\$($a.Sc).sh")))
  for ($i = 1; $i -le 3; $i++) {
    $ex = $a.Extra; $fl = $a.Sc -eq 'fsync'; if ($fl) { Win-Flush }; $t = Get-Date
    # APPSPEED_JAVA (a diagnosis of the Java rows): x512 pins the heap at -Xmx512m (what 2 GB MemTotal gave), serial512 also the
    # serial collector; the value is a keyword because K=V of appspeed_runs cannot hold ':' or '+'.
    if ($a.Sc -eq 'java' -and $env:APPSPEED_JAVA) {
      $jo = @{ x512 = '-Xmx512m'; serial512 = '-XX:+UseSerialGC -Xmx512m' }[$env:APPSPEED_JAVA]
      if ($jo) { $ex = @($ex) + @('-e', "JAVA_TOOL_OPTIONS=$jo") }
    }
    $o = & $podman --url $url run --rm @ex -e "APP_SH=$b64" $a.Img sh -c 'printf %s $APP_SH | base64 -d | sh' 2>&1
    Add "$($a.Sc)_wall" (((Get-Date) - $t).TotalSeconds.ToString('F2', [cultureinfo]::InvariantCulture))
    foreach ($l in $o) { if ("$l" -match '^RESULT (\S+) (\S+)$') { Add $Matches[1] $Matches[2] } else { Write-Host "[$($a.Sc)] $l" } }
    if ($fl) { Win-Flush }
  }
  & $podman --url $url volume rm -f pgvol 2>&1 | Out-Null
  foreach ($k in $vals.Keys) { "SPEED $Label $k $($vals[$k] -join ' ')" | Add-Content "$Out\speed-$Label.partial" }
}
foreach ($k in $vals.Keys) { "SPEED $Label $k $($vals[$k] -join ' ')" | Tee-Object -Append "$Out\speed-$Label.txt" }
& "$repo\tools\windows\podman\start-engine.ps1" -Action stop -Runsc $Runsc -Work $work -Name ci | Out-Null
exit 0
