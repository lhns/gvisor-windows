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
# Probe (probe-m6-oat-*): did the oat gaps apply (elfdata counters), how many ranges a piece holds per AS.
foreach ($pf in "$Out\winstub.txt", "$Out\sandbox-stderr.log") { if (Test-Path $pf) {
  $s.Add("-- PROFSTATS oat and text data keys in $(Split-Path -Leaf $pf) (ns column of text data keys = bytes):"); $s.AddRange([string[]]@(Select-String -Path $pf -Pattern 'PROFSTATS key (elfdata: (oat|debugdata)|mm: text data cache|winstub: text data|winstub %gs site: resync)' | ForEach-Object Line))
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
# Probe (probe-m6-boot): the boot stall. Boot timestamps from init, the marks (guest CPU, threads, stacks, logcat
# timeline), guest CPU per interval, debug events by class and time, the hot debugger sites.
if (Test-Path "$Out\inside\getprop.txt") { $s.Add('-- ro.boottime.* (ns since boot) and boot props'); $s.AddRange([string[]]@(Select-String -Path "$Out\inside\getprop.txt" -Pattern 'ro\.boottime\.|sys\.boot|bootanim|init\.svc\.(zygote|system|bootanim|surfaceflinger)' | ForEach-Object Line | Select-Object -First 60)) }
$prev = $null; $prevName = ''
foreach ($mk in '5min', '10min', '15min', 'end') {
  $f = "$Out\procs-$mk.txt"; if (-not (Test-Path $f)) { continue }
  $cur = @{}; foreach ($l in Get-Content $f) { $x = $l -split ' ', 6; if ($x.Count -eq 6 -and $x[0] -match '^\d+$') { $cur[$x[0]] = [pscustomobject]@{ T = [long]$x[1]; St = $x[2]; Th = $x[3]; S0 = $x[4]; C = $x[5] } } }
  if ($prev) {
    $d = @(foreach ($k in $cur.Keys) { $p0 = $prev[$k]; $b = if ($p0 -and $p0.S0 -eq $cur[$k].S0) { $p0.T } else { 0 }; [pscustomobject]@{ P = $k; D = $cur[$k].T - $b; E = $cur[$k] } })
    $tot = ($d | Measure-Object D -Sum).Sum
    $s.Add("-- guest CPU $prevName -> ${mk}: $([Math]::Round($tot / 100, 1)) s in all ($($cur.Count) processes); top 12: pid cpu_s state threads comm")
    $s.AddRange([string[]]@($d | Sort-Object D -Descending | Select-Object -First 12 | ForEach-Object { '  {0} {1:F1} {2} {3} {4}' -f $_.P, ($_.D / 100), $_.E.St, $_.E.Th, $_.E.C }))
  }
  $prev = $cur; $prevName = $mk
}
foreach ($mk in '5min', '10min', '15min', 'end') { if (Test-Path "$Out\mark-$mk.txt") { $s.AddRange([string[]]@(Get-Content "$Out\mark-$mk.txt" | ForEach-Object { $_.Substring(0, [Math]::Min(220, $_.Length)) })) } }
foreach ($pf in "$Out\winstub.txt", "$Out\sandbox-stderr.log") { if (Test-Path $pf) {
  $ks = @(Select-String -Path $pf -Pattern '^PROFSTATS key (.*?)\s+(\d+)\s+([\d.]+) ms' | ForEach-Object { $g = $_.Matches[0].Groups; [pscustomobject]@{ K = $g[1].Value.Trim(); N = [long]$g[2].Value; Ms = [double]$g[3].Value } })
  $ev = @($ks | Where-Object { $_.K -like 'winstub event: *' })
  $s.Add("-- $(Split-Path -Leaf $pf): debug events by class (count, ms in the Sentry's debug loop): $(($ev | Measure-Object N -Sum).Sum) events, $([int](($ev | Measure-Object Ms -Sum).Sum)) ms")
  $s.AddRange([string[]]@($ev | Sort-Object Ms -Descending | Select-Object -First 25 | ForEach-Object { '  {0,10} {1,10:F1} ms  {2}' -f $_.N, $_.Ms, $_.K }))
  $s.Add('   %fs/%gs debugger runs by reason, and other big counters (top 25 by count, without per-site keys):')
  $s.AddRange([string[]]@($ks | Where-Object { $_.K -notmatch 'hotrip|gsform|gsud2|gsloc|gsrun|at page offset|^winstub event: |encoding not rewritable: ' } | Sort-Object N -Descending | Select-Object -First 25 | ForEach-Object { '  {0,10} {1,10:F1} ms  {2}' -f $_.N, $_.Ms, $_.K }))
  $gf = @($ks | Where-Object { $_.K -like 'winstub gsform *' })
  $s.Add("   %gs sites planned to the debugger by reason | form (prefixes opcode modrm): $($gf.Count) forms, top 25:")
  $s.AddRange([string[]]@($gf | Sort-Object N -Descending | Select-Object -First 25 | ForEach-Object { '  {0,9} {1}' -f $_.N, ($_.K -replace '^winstub gsform ', '') }))
  $gu = @($ks | Where-Object { $_.K -like 'winstub gsud2 *' })
  $s.Add("   ud2 over %gs sites by file | section | reason: $($gu.Count) keys, $(($gu | Measure-Object N -Sum).Sum) sites; top 40:")
  $s.AddRange([string[]]@($gu | Sort-Object N -Descending | Select-Object -First 40 | ForEach-Object { '  {0,9} {1}' -f $_.N, ($_.K -replace '^winstub gsud2 ', '') }))
  $gr = @($ks | Where-Object { $_.K -like 'winstub gsrun *' })
  $s.Add("   EXECUTIONS of %gs ud2 sites (the debugger ran them) by file | section | reason: $(($gr | Measure-Object N -Sum).Sum) runs, top 20:")
  $s.AddRange([string[]]@($gr | Sort-Object N -Descending | Select-Object -First 20 | ForEach-Object { '  {0,9} {1}' -f $_.N, ($_.K -replace '^winstub gsrun ', '') }))
  $gc = @($ks | Where-Object { $_.K -like 'winstub gsloc *' })
  $s.Add("   all %gs sites by file and section: $($gc.Count) keys; top 25:")
  $s.AddRange([string[]]@($gc | Sort-Object N -Descending | Select-Object -First 25 | ForEach-Object { '  {0,9} {1}' -f $_.N, ($_.K -replace '^winstub gsloc ', '') }))
  $hr = @($ks | Where-Object { $_.K -like 'winstub hotrip *' })
  $s.Add("   hot debugger sites: $($hr.Count) distinct, $(($hr | Measure-Object N -Sum).Sum) runs ($(($hr | Where-Object { $_.K -like 'winstub hotrip gs*' } | Measure-Object N -Sum).Sum) %gs); top 15:")
  $s.AddRange([string[]]@($hr | Sort-Object N -Descending | Select-Object -First 15 | ForEach-Object { '  {0,9} {1}' -f $_.N, ($_.K -replace '^winstub hotrip ', '') }))
} }
foreach ($td in "$Out\inside-mid\tombstones", "$Out\inside\tombstones") { if (Test-Path $td) {
  $tf = @(Get-ChildItem $td -File | Sort-Object Name)
  $s.Add("-- $td`: $($tf.Count) files: $(($tf | ForEach-Object { "$($_.Name) $($_.Length)" }) -join ', ')")
  foreach ($f in ($tf | Select-Object -First 6)) { $s.Add("  # $($f.Name)"); $s.AddRange([string[]]@(Select-String -Path $f.FullName -Pattern 'Cmdline:|pid: |signal |Abort message|Cause:|^\s+#0[0-9] |^"main"|^  at ' | Select-Object -First 22 | ForEach-Object { $_.Line.Substring(0, [Math]::Min(200, $_.Line.Length)) })) }
} }
if (Test-Path "$Out\sandbox-stderr.log") { $s.Add('-- nullcall (a jump to a low address: stub view (winstub) and Sentry view (sentry) of rdi, vma/pma, memory ops)'); $s.AddRange([string[]]@(Select-String -Path "$Out\sandbox-stderr.log" -Pattern 'sentry: nullcall' | Select-Object -First 400 | ForEach-Object { $_.Line })); $s.AddRange([string[]]@(Select-String -Path "$Out\sandbox-stderr.log" -Pattern 'winstub: nullcall' | Select-Object -First 120 | ForEach-Object { $_.Line })) }
if (Test-Path "$Out\sandbox-stderr.log") { $s.Add('-- lowfault (a read/write fault below 16 MiB from file text: Sentry original bytes, stub patched bytes, records, veneers)'); $s.AddRange([string[]]@(Select-String -Path "$Out\sandbox-stderr.log" -Pattern 'sentry: lowfault' | Select-Object -First 200 | ForEach-Object { $_.Line })); $s.AddRange([string[]]@(Select-String -Path "$Out\sandbox-stderr.log" -Pattern 'winstub: lowfault' | Select-Object -First 300 | ForEach-Object { $_.Line })) }
if (Test-Path "$Out\sandbox-stderr.log") { $s.Add('-- gsud2 samples (file+offset section, reason: 16 bytes [site] 16 bytes), first 60'); $s.AddRange([string[]]@(Select-String -Path "$Out\sandbox-stderr.log" -Pattern 'gsud2 sample' | Select-Object -First 60 | ForEach-Object { $_.Line -replace '^.*?winstub: gsud2 sample ', '' })) }
if (Test-Path "$Out\hotsites.txt") { $s.Add('-- hotsites.txt'); $s.AddRange([string[]]@(Get-Content "$Out\hotsites.txt" | ForEach-Object { $_.Substring(0, [Math]::Min(260, $_.Length)) })) }
$pp = "$Out\debug\cpu.pprof"
if ((Test-Path $pp) -and (Get-Item $pp).Length -gt 0 -and (Get-Command go -ErrorAction SilentlyContinue)) {
  $s.Add("-- Sentry CPU profile ($((Get-Item $pp).Length) bytes): pprof -top")
  $s.AddRange([string[]]@(& go tool pprof -top -nodecount=30 C:\ci\bin\runsc.exe $pp 2>&1 | Select-Object -First 40 | ForEach-Object { "$_" }))
} else { $s.Add("-- Sentry CPU profile: $(if (Test-Path $pp) { "$((Get-Item $pp).Length) bytes" } else { 'missing' }), go: $([bool](Get-Command go -ErrorAction SilentlyContinue))") }
if (Test-Path "$Out\exec-anon-maps.txt") { $s.Add('-- exec-anon-maps.txt (first 60)'); $s.AddRange([string[]]@(Get-Content "$Out\exec-anon-maps.txt" -TotalCount 60)) }
if (Test-Path "$Out\debug-size.txt") { $s.AddRange([string[]]@(Get-Content "$Out\debug-size.txt")) }
$s.Add('```')
$s | Write-Host
if ($env:GITHUB_STEP_SUMMARY) { $s | Add-Content $env:GITHUB_STEP_SUMMARY }
exit 0
