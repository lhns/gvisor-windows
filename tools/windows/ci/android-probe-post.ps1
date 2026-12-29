<#
.SYNOPSIS
  After android-probe.ps1 (as the runner's admin, which has Python and zstd): the boot summary of the
  strace log, the last complete stream.sh block, the debug log compressed (whole if under -MaxMB
  compressed, else its first and last 200 MB), and the step summary of the job.
#>
param([string]$Out = 'C:\ci\work\out', [string]$Probe = 'C:\ci\bin\probe', [string]$Leg = '', [int]$MaxMB = 500)
$ErrorActionPreference = 'Continue'
function Gz([string]$src, [string]$dst, [long]$skip = 0, [long]$take = -1) {
  $in = [IO.File]::OpenRead($src); $o = [IO.File]::Create($dst); $z = [IO.Compression.GZipStream]::new($o, [IO.Compression.CompressionLevel]::Optimal)
  try {
    if ($skip -gt 0) { [void]$in.Seek($skip, 'Begin') }
    $buf = New-Object byte[] (4MB); $left = $take
    while ($left -ne 0 -and ($n = $in.Read($buf, 0, $(if ($left -lt 0) { $buf.Length } else { [int][Math]::Min($left, $buf.Length) }))) -gt 0) {
      $z.Write($buf, 0, $n); if ($left -gt 0) { $left -= $n }
    }
  } finally { $z.Dispose(); $o.Dispose(); $in.Dispose() }
}
function Py([string[]]$a, [string]$o, [int]$secs) {
  $p = Start-Process python -ArgumentList (@('-I') + $a) -NoNewWindow -PassThru -RedirectStandardOutput $o -RedirectStandardError "$o.err"
  $null = $p.Handle
  if (-not $p.WaitForExit($secs * 1000)) { $p.Kill($true); "timed out after $secs s" | Add-Content $o }
}

$log = "$Out\debug\debug.log"
if (Test-Path "$Out\stream.txt") {
  Py @("$Probe\split.py", "$Out\stream.txt", "$Out\inside-stream") "$Out\split.txt" 300
  # What inside.sh could not get (it keeps nothing from a container that is gone), from the stream.
  if (Test-Path "$Out\inside-stream") {
    foreach ($f in Get-ChildItem "$Out\inside-stream") { if (-not (Test-Path "$Out\inside\$($f.Name)")) { Copy-Item $f.FullName "$Out\inside\$($f.Name)" } }
  }
}
# %gs (ADR 0086): what the platform logged, from the sandbox's stderr and the debug log, before the log goes.
$gsPat = 'winstub: (%gs|TLS)|TLS slots'
$gs = @(foreach ($f in "$Out\sandbox-stderr.log", $log) { if (Test-Path $f) { Select-String -Path $f -Pattern $gsPat | ForEach-Object Line } })
$gs | Set-Content "$Out\gs-log.txt"
# Left %gs sites by kind and view (each address space logs its first 20 per kind, so no line of a kind means 0).
$gsLeft = @($gs | Where-Object { $_ -match 'left unrewritten \(([^;]+); (view [^;]+|no view)' } | ForEach-Object { "$($Matches[1]) | $($Matches[2])" } |
  Group-Object | Sort-Object Count -Descending | ForEach-Object { "$($_.Count)x $($_.Name)" })
$gsOther = @($gs | Where-Object { $_ -notmatch 'left unrewritten' } | Group-Object { $_ -replace '^.*?winstub: ', '' -replace '0x[0-9a-f]+', 'X' -replace '\d+', 'N' } | ForEach-Object { "$($_.Count)x $($_.Group[0] -replace '^.*?winstub: ', 'winstub: ')" })
if (Test-Path $log) {
  # The end of the debug log and its first fatal lines, before it goes (a sandbox that dies early: why).
  $dt = [Collections.Generic.List[string]]::new()
  try {
    $fs = [IO.File]::Open($log, 'Open', 'Read', 'ReadWrite,Delete')
    try {
      $n = [int][Math]::Min(64KB, $fs.Length); [void]$fs.Seek(-$n, 'End'); $b = New-Object byte[] $n; [void]$fs.Read($b, 0, $n)
      $dt.Add("-- debug.log: $($fs.Length) bytes; last lines:"); $dt.AddRange([string[]]@(([Text.Encoding]::UTF8.GetString($b) -split "`n") | Select-Object -Last 60))
    } finally { $fs.Dispose() }
  } catch { $dt.Add("debug.log: $($_.Exception.Message)") }
  $dt.Add('-- debug.log: first panic/fatal lines'); $dt.AddRange([string[]]@(Select-String -Path $log -Pattern 'panic|fatal error|^F\d{4} |sentry exit|ExitStatus|exited with' | Select-Object -First 30 | ForEach-Object Line))
  $dt | Set-Content "$Out\debug-tail.txt"
  Py @("$Probe\summary.py", 'runsc', $log, "$Out\inside") "$Out\summary.txt" 1200
  $raw = (Get-Item $log).Length
  $t = [Diagnostics.Stopwatch]::StartNew()
  if (Get-Command zstd -ErrorAction SilentlyContinue) { & zstd -q -T0 -3 -f $log -o "$log.zst"; $z = "$log.zst" } else { Gz $log "$log.gz"; $z = "$log.gz" }
  $zs = (Get-Item $z).Length
  "debug log: $([int]($raw / 1MB)) MB raw, $([int]($zs / 1MB)) MB compressed in $([int]$t.Elapsed.TotalSeconds) s" | Tee-Object "$Out\debug-size.txt" | Write-Host
  if ($zs -gt $MaxMB * 1MB) {
    Remove-Item $z
    Gz $log "$log.head.gz" 0 (200MB); Gz $log "$log.tail.gz" ([Math]::Max(0, $raw - 200MB))
    "too big: kept the first and last 200 MB" | Add-Content "$Out\debug-size.txt"
  }
  Remove-Item $log
}

# Step summary.
$s = [Collections.Generic.List[string]]::new()
$s.Add("### windows-android-probe $Leg"); $s.Add('```')
foreach ($f in 'runner.txt', 'state.txt', 'create.err', 'start.txt') { if (Test-Path "$Out\$f") { $s.Add("-- $f"); $s.AddRange([string[]]@(Get-Content "$Out\$f" -TotalCount 12)) } }
if (Test-Path "$Out\inside\checks.txt") { $s.Add('-- checks.txt'); $s.AddRange([string[]]@(Get-Content "$Out\inside\checks.txt")) }
if (Test-Path "$Out\summary.txt") { $s.Add('-- summary.txt'); $s.AddRange([string[]]@(Get-Content "$Out\summary.txt" -TotalCount 3)); $s.AddRange([string[]]@(Select-String -Path "$Out\summary.txt" -Pattern '^crash: ' | Select-Object -First 25 | ForEach-Object Line)) }
if (Test-Path "$Out\resources.csv") {
  $rows = @(Import-Csv "$Out\resources.csv" | Where-Object { $_.time })
  if ($rows.Count) {
    $m = { param($c) ($rows | ForEach-Object { [double]$_.$c } | Measure-Object -Maximum).Maximum }
    $s.Add("-- resources: $($rows.Count) samples, peak commit $(& $m 'commit_mb') MB (limit $($rows[0].commit_limit_mb) MB), min avail RAM $(($rows | ForEach-Object { [double]$_.avail_mb } | Measure-Object -Minimum).Minimum) MB, peak runsc tree private $(& $m 'tree_private_mb') MB, working set $(& $m 'tree_ws_mb') MB, cpu $(& $m 'tree_cpu_s') s")
  }
}
if (Test-Path "$Out\bindprop.txt") { $s.Add('-- bindprop.txt'); $s.AddRange([string[]]@(Get-Content "$Out\bindprop.txt" -TotalCount 40)) }
$s.Add("-- %gs/TLS log: $($gs.Count) lines; left sites logged, by kind and view:"); $s.AddRange([string[]]@($gsLeft | Select-Object -First 40))
$s.Add('-- %gs/TLS log, other lines (grouped):'); $s.AddRange([string[]]@($gsOther | Select-Object -First 20))
# The winstub state: winstub.stacks.txt (memdump -stacks before the kill), else hang.txt (RUNSC_HANG_DUMP).
$wf = @("$Out\winstub.stacks.txt", "$Out\debug\hang.txt" | Where-Object { Test-Path $_ }) | Select-Object -First 1
if ($wf) {
  # One %gs line per live address space (dumpFSSites): sum every number column, print the lines with a left site.
  $ws = @(Select-String -Path $wf -Pattern '%gs: ' | ForEach-Object Line)
  $s.Add("-- $(Split-Path -Leaf $wf): $($ws.Count) live address spaces with a %gs line ($(@(Select-String -Path $wf -Pattern '^uptime' | ForEach-Object Line) -join ' ')); sums:")
  $sum = $null
  foreach ($l in $ws) {
    $n = @([regex]::Matches($l, '\d+') | ForEach-Object { [long]$_.Value })
    if ($null -eq $sum) { $sum = $n; $tpl = $l } elseif ($n.Count -eq $sum.Count) { for ($i = 0; $i -lt $n.Count; $i++) { $sum[$i] += $n[$i] } }
  }
  if ($null -ne $sum) { $script:i = 0; $s.Add([regex]::Replace($tpl.Trim(), '\d+', { param($m) $v = $sum[$script:i]; $script:i++; "$v" })) }
  $s.Add('   lines with a left site (first 20):')
  $s.AddRange([string[]]@($ws | Where-Object { $_ -match 'left as they are: ([^;]+);' -and (@([regex]::Matches($Matches[1], '\d+') | ForEach-Object { [long]$_.Value }) | Measure-Object -Sum).Sum -gt 0 } | Select-Object -First 20))
} else { $s.Add('-- no winstub state dump (winstub.stacks.txt, hang.txt)') }
# The whole sandbox's %gs counters (PROFSTATS keys; exited processes included): from memdump before the kill
# (winstub.txt) and from the sandbox's exit (its stderr).
foreach ($pf in "$Out\winstub.txt", "$Out\sandbox-stderr.log") { if (Test-Path $pf) {
  $s.Add("-- PROFSTATS %gs/TEB keys in $(Split-Path -Leaf $pf):"); $s.AddRange([string[]]@(Select-String -Path $pf -Pattern 'PROFSTATS key winstub (%gs|.*TEB)' | ForEach-Object Line))
} }
# The sandbox process: its raw state (before and after the kill) and its stderr/stdout (std log lines of the
# platform, a Go panic, init's stdio).
foreach ($f in 'sandbox-state.json', 'sandbox-state-end.json') { if (Test-Path "$Out\$f") { $s.Add("-- $f"); $s.Add(((Get-Content -Raw "$Out\$f") -replace '\s+', ' ')) } else { $s.Add("-- $f missing") } }
foreach ($f in 'sandbox-stderr.log', 'sandbox-stdout.log') {
  if (-not (Test-Path "$Out\$f")) { $s.Add("-- $f missing"); continue }
  $all = @(Get-Content "$Out\$f")
  $np = @($all | Where-Object { $_ -notmatch '^PROFSTATS ' })
  $s.Add("-- ${f}: $((Get-Item "$Out\$f").Length) bytes, $($all.Count) lines, $(@($all | Where-Object { $_ -match 'winstub' }).Count) with winstub; first 20 and last 60 lines without PROFSTATS:")
  $s.AddRange([string[]]@($np | Select-Object -First 20)); if ($np.Count -gt 20) { $s.Add('...'); $s.AddRange([string[]]@($np | Select-Object -Skip 20 | Select-Object -Last 60)) }
}
if (Test-Path "$Out\debug-tail.txt") { $s.AddRange([string[]]@(Get-Content "$Out\debug-tail.txt")) }
if (Test-Path "$Out\exec-anon-maps.txt") { $s.Add('-- exec-anon-maps.txt (first 60)'); $s.AddRange([string[]]@(Get-Content "$Out\exec-anon-maps.txt" -TotalCount 60)) }
if (Test-Path "$Out\debug-size.txt") { $s.AddRange([string[]]@(Get-Content "$Out\debug-size.txt")) }
$s.Add('```')
$s | Write-Host
if ($env:GITHUB_STEP_SUMMARY) { $s | Add-Content $env:GITHUB_STEP_SUMMARY }
exit 0
