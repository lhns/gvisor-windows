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
if (Test-Path "$Out\debug\hang.txt") { $s.Add('-- hang.txt'); $s.AddRange([string[]]@(Get-Content "$Out\debug\hang.txt" -TotalCount 15)) }
if (Test-Path "$Out\debug-size.txt") { $s.AddRange([string[]]@(Get-Content "$Out\debug-size.txt")) }
$s.Add('```')
$s | Write-Host
if ($env:GITHUB_STEP_SUMMARY) { $s | Add-Content $env:GITHUB_STEP_SUMMARY }
exit 0
