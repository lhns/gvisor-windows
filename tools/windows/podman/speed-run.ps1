# Windows half of the speed table (docs/results/1w-speed-table.md), as the standard CI user: starts the engine in
# runsc.exe (erofs root) in the given fs mode and runs the workloads of tools/windows/bench/speed-inner.sh, an image
# pull and a small apt build through it, three times each (the Linux twin is tools/windows/bench/speed-driver.sh).
# Writes "SPEED <mode> <name> <v1> <v2> <v3>" lines to -Out\speed-<mode>.txt; a failed command counts as "fail".
param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][ValidateSet('native', 'rewrite', 'rewrite-fxsave')][string]$Mode, [Parameter(Mandatory)][string]$Out,
  [string]$Label = '', [string]$Extra = '')
$ErrorActionPreference = 'Continue'
# -Label names the run in the output (default the mode); -Extra K=V+K=V: environment of this run (as apps-run.ps1).
if (-not $Label) { $Label = $Mode }
foreach ($kv in ($Extra -split '\+' | Where-Object { $_ })) { $k, $v = $kv -split '=', 2; Set-Item "Env:$k" $v; Write-Host "env $k=$v" }
$repo = (Resolve-Path "$PSScriptRoot\..\..\..").Path
$runsc = "$Root\bin\runsc.exe"
$podman = (Get-ChildItem "$Root\tools" -Recurse -Filter podman.exe | Select-Object -First 1).FullName
$work = "$Root\std\engine-$Label"
New-Item -ItemType Directory -Force $Out | Out-Null
$env:WINSTUB_FSMODE = if ($Mode -eq 'native') { 'native' } else { 'rewrite' }
if ($Mode -eq 'rewrite-fxsave') { $env:WINSTUB_FPMODE = 'fxsave' }
$img = 'mirror.gcr.io/library/alpine:3.20'; $deb = 'mirror.gcr.io/library/debian:12-slim'
try { & "$repo\tools\windows\podman\start-engine.ps1" -Runsc $runsc -Work $work -Name ci -Image "$Root\podman.erofs" -Podman $podman -Quiet } catch { Write-Host "engine start failed: $_"; exit 1 }
$url = 'unix://' + ((Get-Content "$work\sock.path") -replace '^[A-Za-z]:', '' -replace '\\', '/')
# (the checkout has CRLF line ends on Windows; sh needs LF)
$b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(([IO.File]::ReadAllText("$repo\tools\windows\bench\speed-inner.sh") -replace "`r`n", "`n")))
$vals = [ordered]@{}
function Add($n, $v) { if (-not $vals.Contains($n)) { $vals[$n] = @() }; $vals[$n] += $v }
& $podman --url $url pull -q $img | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Host "pull of $img failed"; exit 1 }
$cf = "$Root\std\speed-build"; New-Item -ItemType Directory -Force $cf | Out-Null
"FROM $deb`nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends file >/dev/null`n" | Set-Content "$cf\Containerfile" -Encoding ascii
for ($i = 1; $i -le 3; $i++) {
  $got = 0
  $o = & $podman --url $url run --rm -e "SPEED_SH=$b64" $img sh -c 'printf %s $SPEED_SH | base64 -d | sh' 2>&1
  $rc = $LASTEXITCODE
  foreach ($l in $o) { if ("$l" -match '^RESULT (\S+) (\S+)$') { Add $Matches[1] $Matches[2]; $got++ } else { Write-Host $l } }
  if ($rc -ne 0 -or $got -ne 5) { Write-Host "workloads: exit $rc, $got of 5 results"; foreach ($n in 'forkexec_1000', 'files_create', 'files_stat', 'files_delete', 'cpu_loop') { if (@($vals[$n]).Count -lt $i) { Add $n 'fail' } } }
  & $podman --url $url rmi -f $deb 2>&1 | Out-Null
  $t = Get-Date; & $podman --url $url pull -q $deb 2>&1 | Out-Null; $rc = $LASTEXITCODE
  Add 'pull' $(if ($rc -eq 0) { ((Get-Date) - $t).TotalSeconds.ToString('F2', [cultureinfo]::InvariantCulture) } else { 'fail' })
  $t = Get-Date; & $podman --url $url build -q --no-cache -t speed-build $cf 2>&1 | Select-Object -Last 3 | Write-Host; $rc = $LASTEXITCODE
  Add 'build' $(if ($rc -eq 0) { ((Get-Date) - $t).TotalSeconds.ToString('F2', [cultureinfo]::InvariantCulture) } else { 'fail' })
  & $podman --url $url rmi -f speed-build 2>&1 | Out-Null
}
foreach ($k in $vals.Keys) { "SPEED $Label $k $($vals[$k] -join ' ')" | Tee-Object -Append "$Out\speed-$Label.txt" }
& "$repo\tools\windows\podman\start-engine.ps1" -Action stop -Runsc $runsc -Work $work -Name ci | Out-Null
exit 0
