# Start-up split of the engine (docs/results/1w-speed-table.md), as the standard CI user, with GVISOR_PROFSTATS on:
#  - the engine's start: wall time until the API answers (polled every 0.2 s), and the time the platform spent patching
#    text (winstub scan and patch: the "winstub text:" counters, summed over address spaces, not wall time) in that life;
#  - the first python3 exec in the engine's image: one-shot runsc runs of the engine's own bundle and root
#    (podman.erofs) with `true`, one `python3 -c pass` and two of them. The counters are only dumped when runsc exits,
#    so each variant is its own life: the one-shot with `true` is the boot baseline, python3 once minus `true` is the first
#    exec, twice minus once the second.
# Three rounds; "STARTUP" lines (and the counters of the last python3 life) go to -Out\startup-<mode>.txt.
param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][ValidateSet('native', 'rewrite', 'rewrite-fxsave')][string]$Mode, [Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Continue'
$repo = (Resolve-Path "$PSScriptRoot\..\..\..").Path
$runsc = "$Root\bin\runsc.exe"
$podman = (Get-ChildItem "$Root\tools" -Recurse -Filter podman.exe | Select-Object -First 1).FullName
New-Item -ItemType Directory -Force $Out | Out-Null
$env:WINSTUB_FSMODE = if ($Mode -eq 'native') { 'native' } else { 'rewrite' }
if ($Mode -eq 'rewrite-fxsave') { $env:WINSTUB_FPMODE = 'fxsave' }
$env:GVISOR_PROFSTATS = '1'
function Patch([string[]]$errFiles) {
  $ms = 0.0; $n = 0; $all = @()
  foreach ($f in $errFiles) {
    foreach ($l in Get-Content $f -ErrorAction SilentlyContinue) {
      if ($l -match '^PROFSTATS key winstub text: (.*?)\s+(\d+)\s+([\d.]+) ms$') { $ms += [double]$Matches[3]; $n += [int]$Matches[2] }
      if ($l -match '^PROFSTATS (key winstub|switch)' -or $l -match 'winstub: hot %fs') { $all += "    $($l.Trim())" }
    }
  }
  [pscustomobject]@{ Ms = $ms; Count = $n; Lines = $all }
}
function Engine([string]$work) {
  $sw = [Diagnostics.Stopwatch]::StartNew()
  try { & "$repo\tools\windows\podman\start-engine.ps1" -Runsc $runsc -Work $work -Name ci -Image "$Root\podman.erofs" -Quiet | Out-Null } catch { Write-Host "engine start failed: $_"; return $null }
  $url = 'unix://' + ((Get-Content "$work\sock.path") -replace '^[A-Za-z]:', '' -replace '\\', '/')
  $ok = $false
  while ($sw.Elapsed.TotalSeconds -lt 300) {
    & $podman --url $url version *> $null
    if ($LASTEXITCODE -eq 0) { $ok = $true; break }
    Start-Sleep -Milliseconds 200
  }
  $wall = $sw.Elapsed.TotalSeconds
  & "$repo\tools\windows\podman\start-engine.ps1" -Action stop -Runsc $runsc -Work $work -Name ci | Out-Null
  if (-not $ok) { return $null }
  $p = Patch @(Get-ChildItem "$work\logs\engine-*.err" | ForEach-Object FullName)
  [pscustomobject]@{ Wall = $wall; Patch = $p }
}
# A one-shot life of the engine's bundle (same root, mounts and flags) running `sh -c $cmd`.
function OneShot([string]$work, [string]$tag, [string]$cmd) {
  $b = "$work\oneshot-$tag"; New-Item -ItemType Directory -Force $b | Out-Null
  $cfg = Get-Content "$work\bundle\config.json" -Raw | ConvertFrom-Json
  $cfg.process.args = @('sh', '-c', $cmd)
  $cfg | ConvertTo-Json -Depth 10 | Set-Content "$b\config.json" -Encoding ascii
  $err = "$b\stderr.txt"
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $p = Start-Process -FilePath $runsc -ArgumentList @('--network=none', '--overlay2=root:memory', '--in-sandbox-cgroup=v2', 'run', '-bundle', $b, "oneshot-$tag") `
    -NoNewWindow -Wait -PassThru -RedirectStandardError $err -RedirectStandardOutput "$b\stdout.txt"
  $wall = $sw.Elapsed.TotalSeconds
  if ($p.ExitCode -ne 0) { Write-Host "one-shot $tag exit $($p.ExitCode): $(Get-Content $err -TotalCount 5)"; return $null }
  [pscustomobject]@{ Wall = $wall; Patch = (Patch @($err)) }
}
$med = { param($xs) $s = @($xs | Sort-Object); $s[[int]($s.Count / 2)] }
$f2 = { param($x) ([double]$x).ToString('F2', [cultureinfo]::InvariantCulture) }
$f0 = { param($x) ([double]$x).ToString('F0', [cultureinfo]::InvariantCulture) }
$Eng = @(); $V = @{ true = @(); py1 = @(); py2 = @() }
$cmds = @{ true = '/bin/true'; py1 = 'python3 -c pass'; py2 = 'python3 -c pass; python3 -c pass' }
for ($i = 1; $i -le 3; $i++) {
  $work = "$Root\std\su-$Mode-$i"
  $one = Engine $work
  if ($one) { $Eng += $one }
  foreach ($k in 'true', 'py1', 'py2') { $r = OneShot $work "$k-$i" $cmds[$k]; if ($r) { $V[$k] += $r } }
}
if ($Eng.Count -lt 3 -or $V.true.Count -lt 3 -or $V.py1.Count -lt 3 -or $V.py2.Count -lt 3) {
  "STARTUP ${Mode}: some runs failed (engine $($Eng.Count), true $($V.true.Count), python3 once $($V.py1.Count), twice $($V.py2.Count) of 3)" | Tee-Object -Append "$Out\startup-$Mode.txt"
}
$o = @()
if ($Eng.Count) { $o += "STARTUP ${Mode} engine start until the API answers: wall $(& $f2 (& $med ($Eng | ForEach-Object Wall))) s, patching $(& $f0 (& $med ($Eng | ForEach-Object { $_.Patch.Ms }))) ms in $(& $med ($Eng | ForEach-Object { $_.Patch.Count })) patched texts (the whole life, including the stop; median of $($Eng.Count))" }
foreach ($k in 'true', 'py1', 'py2') {
  if ($V[$k].Count) { $o += "STARTUP ${Mode} one-shot of the engine image running '$($cmds[$k])': wall $(& $f2 (& $med ($V[$k] | ForEach-Object Wall))) s, patching $(& $f0 (& $med ($V[$k] | ForEach-Object { $_.Patch.Ms }))) ms in $(& $med ($V[$k] | ForEach-Object { $_.Patch.Count })) patched texts (median of $($V[$k].Count))" }
}
if ($V.py1.Count) { $o += "STARTUP ${Mode} counters of the last python3 one-shot:"; $o += $V.py1[-1].Patch.Lines }
$o | Tee-Object -Append "$Out\startup-$Mode.txt"
exit 0
