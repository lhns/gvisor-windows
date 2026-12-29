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
foreach ($wf in "$Out\winstub-state.txt", "$Out\debug\hang.txt") { if (Test-Path $wf) {
  # One %gs line per live address space (dumpFSSites): sum every number column, print the lines with a left site.
  $ws = @(Select-String -Path $wf -Pattern '%gs: ' | ForEach-Object Line)
  $s.Add("-- $(Split-Path -Leaf $wf)")
  $sum = $null
  foreach ($l in $ws) {
    $n = @([regex]::Matches($l, '\d+') | ForEach-Object { [long]$_.Value })
    if ($null -eq $sum) { $sum = $n; $tpl = $l } elseif ($n.Count -eq $sum.Count) { for ($i = 0; $i -lt $n.Count; $i++) { $sum[$i] += $n[$i] } }
  }
  $s.Add("-- winstub-state.txt: $($ws.Count) live address spaces with a %gs line; sums:")
  if ($null -ne $sum) { $i = 0; $s.Add([regex]::Replace($tpl.Trim(), '\d+', { param($m) $v = $sum[$script:i]; $script:i++; "$v" })) }
  $s.Add('   lines with a left site (first 20):')
  $s.AddRange([string[]]@($ws | Where-Object { $_ -match 'left as they are: (\d+) data-like, (\d+) lazy file text not reached, (\d+) lazy anon' -and ([long]$Matches[1] + [long]$Matches[2] + [long]$Matches[3]) -gt 0 } | Select-Object -First 20))
} }
if (Test-Path "$Out\exec-anon-maps.txt") { $s.Add('-- exec-anon-maps.txt (first 60)'); $s.AddRange([string[]]@(Get-Content "$Out\exec-anon-maps.txt" -TotalCount 60)) }
if (Test-Path "$Out\debug\hang.txt") { $s.Add('-- hang.txt'); $s.AddRange([string[]]@(Get-Content "$Out\debug\hang.txt" -TotalCount 15)) }
if (Test-Path "$Out\debug-size.txt") { $s.AddRange([string[]]@(Get-Content "$Out\debug-size.txt")) }
$s.Add('```')
$s | Write-Host
if ($env:GITHUB_STEP_SUMMARY) { $s | Add-Content $env:GITHUB_STEP_SUMMARY }
exit 0
