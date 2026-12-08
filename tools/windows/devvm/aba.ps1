param([string]$Exe, [string]$DataHome = 'C:\Users\pierr\AppData\Local\Temp\ppgv4', [string[]]$Legs = @('lockdown','appcontainer','lockdown','appcontainer'), [int]$N = 20)
$env:LOCALAPPDATA = $DataHome
$env:GVISOR_PROFSTATS = '1'
function Get-DefCpu { $p = Get-Process MsMpEng -ErrorAction SilentlyContinue; if ($p) { [math]::Round($p.TotalProcessorTime.TotalSeconds, 1) } else { 'n/a' } }
$i = 0
foreach ($v in $Legs) {
  $i++
  $env:WINSTUB_SANDBOX = $v
  & $Exe stop *> $null
  $d0 = Get-DefCpu
  $t = [Diagnostics.Stopwatch]::StartNew(); & $Exe start *> $null; $start = $t.Elapsed.TotalSeconds
  & $Exe podman pull -q docker.io/library/alpine:3.20 *> $null
  $runs = @()
  for ($k = 0; $k -lt $N; $k++) { $t.Restart(); & $Exe podman run --rm docker.io/library/alpine:3.20 true *> $null; $runs += $t.Elapsed.TotalSeconds }
  $t.Restart(); & $Exe podman run --rm docker.io/library/alpine:3.20 sh -c 'i=0; while [ $i -lt 200 ]; do /bin/true; i=$((i+1)); done' *> $null; $fork = $t.Elapsed.TotalSeconds
  $d1 = Get-DefCpu
  $s = $runs | Sort-Object
  "LEG $i $v start {0:N1}s run-median {1:N2}s run-min {2:N2}s run-max {3:N2}s fork200 {4:N2}s defender-cpu {5}->{6}" -f $start, $s[[int]($s.Count/2)], $s[0], $s[-1], $fork, $d0, $d1
  & $Exe stop *> $null
  $log = Get-ChildItem "$DataHome\podman-portable\instances\default\logs\engine-*.err" | Sort-Object LastWriteTime | Select-Object -Last 1
  Select-String -Path $log.FullName -Pattern 'winstub: sandbox|new stub|stub start|recycl|CreateUserProcess|lowbox' | Select-Object -First 12 | ForEach-Object { "  " + $_.Line }
}
Remove-Item Env:WINSTUB_SANDBOX, Env:GVISOR_PROFSTATS
