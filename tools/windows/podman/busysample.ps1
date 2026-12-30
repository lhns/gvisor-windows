# Thread states of runsc.exe and the winstub-*.exe processes every 250 ms, for one busy round of appstart-run.ps1 -Kind busystart
# (where the CPU goes while a container's busy loops run: pp:engine-win-busy-container-starves-engine). Groups: runsc; hot (the
# stubs of container A, -HotPids); other (every other stub). Ends when -StopFile exists (or after -MaxSeconds). One line per group,
# "SAMPLE <tag> <group> samples=.. threads=.. running=.. ready=.. standby=.. wait=.. readyprio=p:n,.. waitreasons=r:avg,.. cpu_s=.. window_s=..",
# is appended to -ResFile; the per-sample rows go to <Out>\busysample-<tag>.csv.
param([Parameter(Mandatory)][string]$Out, [Parameter(Mandatory)][string]$Tag, [Parameter(Mandatory)][string]$ResFile,
  [string]$HotPids = 'none', [Parameter(Mandatory)][string]$StopFile, [int]$MaxSeconds = 150)
$ErrorActionPreference = 'SilentlyContinue'
$inv = [cultureinfo]::InvariantCulture
$hot = @{}; foreach ($x in ($HotPids -split ',')) { if ($x -match '^\d+$') { $hot[[int]$x] = $true } }
$groups = 'runsc', 'hot', 'other'
$agg = @{}; foreach ($g in $groups) { $agg[$g] = @{ n = 0; th = 0; run = 0; ready = 0; standby = 0; wait = 0; rprio = @{}; wr = @{}; cpu0 = @{}; cpu1 = @{} } }
$csv = "$Out\busysample-$Tag.csv"
't,group,threads,running,ready,standby,wait,readyprio,basepriority,waitreasons' | Set-Content $csv
function Hist($h) { (@($h.Keys | Sort-Object | ForEach-Object { "${_}:$($h[$_])" })) -join ';' }
$t0 = [DateTimeOffset]::UtcNow; $first = $true; $last = $t0
while (-not (Test-Path $StopFile) -and ([DateTimeOffset]::UtcNow - $t0).TotalSeconds -lt $MaxSeconds) {
  $now = [DateTimeOffset]::UtcNow; $last = $now
  $s = @{}; foreach ($g in $groups) { $s[$g] = @{ th = 0; run = 0; ready = 0; standby = 0; wait = 0; rprio = @{}; bp = @{}; wr = @{} } }
  foreach ($p in @(Get-Process | Where-Object { $_.Name -eq 'runsc' -or $_.Name -like 'winstub-*' })) {
    $g = if ($p.Name -eq 'runsc') { 'runsc' } elseif ($hot.ContainsKey($p.Id)) { 'hot' } else { 'other' }
    $a = $agg[$g]; $c = $s[$g]
    try { $cpu = $p.TotalProcessorTime.TotalSeconds; if (-not $a.cpu0.ContainsKey($p.Id)) { $a.cpu0[$p.Id] = $(if ($first) { $cpu } else { 0 }) }; $a.cpu1[$p.Id] = $cpu } catch {}
    try {
      foreach ($th in $p.Threads) {
        try {
          $st = "$($th.ThreadState)"; $pr = [int]$th.CurrentPriority; $bp = [int]$th.BasePriority
          $c.th++; $c.bp["$bp"]++
          switch ($st) {
            'Running' { $c.run++ }
            'Ready' { $c.ready++; $c.rprio["$pr"]++ }
            'Standby' { $c.standby++ }
            'Wait' { $c.wait++; $c.wr["$($th.WaitReason)"]++ }
          }
        } catch {}
      }
    } catch {}
  }
  $first = $false
  $ts = ($now - $t0).TotalSeconds.ToString('F2', $inv)
  foreach ($g in $groups) {
    $c = $s[$g]; $a = $agg[$g]
    $a.n++; $a.th += $c.th; $a.run += $c.run; $a.ready += $c.ready; $a.standby += $c.standby; $a.wait += $c.wait
    foreach ($k in $c.rprio.Keys) { $a.rprio[$k] += $c.rprio[$k] }
    foreach ($k in $c.wr.Keys) { $a.wr[$k] += $c.wr[$k] }
    "$ts,$g,$($c.th),$($c.run),$($c.ready),$($c.standby),$($c.wait),$(Hist $c.rprio),$(Hist $c.bp),$(Hist $c.wr)" | Add-Content $csv
  }
  Start-Sleep -Milliseconds 250
}
$win = ($last - $t0).TotalSeconds
$lines = foreach ($g in $groups) {
  $a = $agg[$g]; $k = [math]::Max($a.n, 1)
  $cpu = 0.0; foreach ($id in $a.cpu1.Keys) { $cpu += $a.cpu1[$id] - $a.cpu0[$id] }
  $wr = (@($a.wr.Keys | Sort-Object | ForEach-Object { "${_}:" + ($a.wr[$_] / $k).ToString('F2', $inv) })) -join ','
  'SAMPLE {0} {1} samples={2} threads={3} running={4} ready={5} standby={6} wait={7} readyprio={8} waitreasons={9} cpu_s={10} window_s={11}' -f $Tag, $g, $a.n,
    ($a.th / $k).ToString('F1', $inv), ($a.run / $k).ToString('F2', $inv), ($a.ready / $k).ToString('F2', $inv), ($a.standby / $k).ToString('F2', $inv),
    ($a.wait / $k).ToString('F1', $inv), $(if ($a.rprio.Count) { (@($a.rprio.Keys | Sort-Object { [int]$_ } | ForEach-Object { "${_}:$($a.rprio[$_])" })) -join ',' } else { 'none' }),
    $(if ($wr) { $wr } else { 'none' }), $cpu.ToString('F2', $inv), $win.ToString('F1', $inv)
}
$lines | Add-Content $ResFile
$lines
