# Postgres start and durable writes, repeated (docs/results/3b-stage2-pg-start-fsync.md), as the standard CI user.
# 1. Engine in runsc.exe (as apps-run.ps1), pull postgres:16, then -Runs x pgstart.sh, each in a fresh container.
# 2. -Sets x (Windows flush set, container pg_test_fsync, Windows flush set), so both sides see the same disk moment.
#    A flush set: -Warm discarded then 200 x (write 8 KiB at offset 0 of a 16 MiB file, FileStream.Flush($true)), each
#    op timed; prints the mean and the median, p90 and max of the op times. Then one set
#    each of the variants of Win-Flush.
# Then 3 x cpu.sh (the CPU loop of results 2y).
# 3. -ProfRuns > 0: the engine restarts (image stays on disk, in-memory caches go) with GVISOR_PROFSTATS=1 and
#    RUNSC_CPUPROFILE, runs pgstart.sh that often with a memdump (memory and counters) after each, stops; the
#    final counters land in the engine's .err log.
# 4. The engine restarts once more with GVISOR_PROFSTATS=1 for synctrace.sh (1000 x write + fdatasync in place, the same
#    with fsync, 1000 appends + fdatasync).
# Lines "SPEED <label> <name> <v>..." go to -Out\speed-<label>.txt; "AT <label> <what> <utc time>" mark each step.
param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][ValidateSet('native', 'rewrite', 'rewrite-fxsave')][string]$Mode,
  [Parameter(Mandatory)][string]$Out, [string]$Label = '', [int]$Runs = 7, [int]$Sets = 5, [int]$Warm = 20, [int]$ProfRuns = 7)
$ErrorActionPreference = 'Continue'
$repo = (Resolve-Path "$PSScriptRoot\..\..\..").Path
if (-not $Label) { $Label = $Mode }
$Runsc = "$Root\bin\runsc.exe"
$podman = (Get-ChildItem "$Root\tools" -Recurse -Filter podman.exe | Select-Object -First 1).FullName
$work = "$Root\std\pg-$Label"
$img = 'docker.io/library/postgres:16'
New-Item -ItemType Directory -Force $Out | Out-Null
$env:WINSTUB_FSMODE = if ($Mode -eq 'native') { 'native' } else { 'rewrite' }
if ($Mode -eq 'rewrite-fxsave') { $env:WINSTUB_FPMODE = 'fxsave' }
function At($what) { "AT $Label $what $((Get-Date).ToUniversalTime().ToString('HH:mm:ss.fff'))" | Tee-Object -Append "$Out\speed-$Label.txt" }
function Engine($action) { & "$repo\tools\windows\podman\start-engine.ps1" -Action $action -Runsc $Runsc -Work $work -Name ci -Image "$Root\podman.erofs" -Podman $podman -Quiet }
function Lf($p) { [IO.File]::ReadAllText($p) -replace "`r`n", "`n" }
$vals = [ordered]@{}; $pre = ''
function Add($n, $v) { $n = "$pre$n"; if (-not $vals.Contains($n)) { $vals[$n] = @() }; $vals[$n] += $v }
function Flush-All { foreach ($k in $vals.Keys) { "SPEED $Label $k $($vals[$k] -join ' ')" | Tee-Object -Append "$Out\speed-$Label.txt" }; $vals.Clear() }
function Run-App($sc, [switch]$Wall, $image = $img) {
  $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((Lf "$repo\tools\windows\bench\apps\lib.sh") + (Lf "$repo\tools\windows\bench\apps\$sc.sh")))
  $t = Get-Date
  $o = & $podman --url $url run --rm -v pgvol:/pgdata -e "APP_SH=$b64" $image sh -c 'printf %s $APP_SH | base64 -d | sh' 2>&1
  if ($Wall) { Add "${sc}_wall" ('{0:N2}' -f ((Get-Date) - $t).TotalSeconds) }
  foreach ($l in $o) { if ("$l" -match '^RESULT (\S+) (\S+)$') { Add $Matches[1] $Matches[2] } else { Write-Host "[$sc] $l" } }
}
# NtFlushBuffersFileEx with FLUSH_FLAGS_FILE_DATA_SYNC_ONLY (4): the fdatasync of NTFS (data and the metadata needed
# to read it back).
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class PgFlush {
  [StructLayout(LayoutKind.Sequential)] struct Iosb { public IntPtr Status; public IntPtr Info; }
  [DllImport("ntdll.dll")] static extern int NtFlushBuffersFileEx(IntPtr h, uint flags, IntPtr p, uint n, out Iosb io);
  public static int DataSync(Microsoft.Win32.SafeHandles.SafeFileHandle h) { Iosb io; return NtFlushBuffersFileEx(h.DangerousGetHandle(), 4, IntPtr.Zero, 0, out io); }
}
'@
# One flush set, $How: '' FlushFileBuffers; 'mt' also sets the write time before each flush, as the Sentry does on
# every write to a cache=watched mount (winhost noteOwnWrite); 'ds' / 'mtds' the same with the data-sync flush;
# 'oc' / 'ocmt' open and close a handle for the write and another for the flush, as winhost WriteAt and Sync do.
# 'ap' appends to a new file instead (each flush also commits a size change). All others write in place at offset 0.
function Win-Flush($How = '') {
  $p = "$work\storage\flush-test.tmp"; $buf = New-Object byte[] 8192; $k = "win_flush$How"
  $fs = [IO.FileStream]::new($p, 'Create', 'ReadWrite', 'ReadWrite', 8192); $ap = $How -eq 'ap'; if (-not $ap) { $fs.SetLength(16MB) }; $fs.Flush($true)
  $ms = New-Object double[] 200; $sw = [Diagnostics.Stopwatch]::new(); $mt = $How -like '*mt*'; $ds = $How -like '*ds'; $oc = $How -like 'oc*'; $st = 0
  for ($n = -$Warm; $n -lt 200; $n++) {
    $sw.Restart()
    if ($oc) {  # as winhost: a handle of its own for the write and for the flush
      $w = [IO.FileStream]::new($p, 'Open', 'ReadWrite', 'ReadWrite', 1); $w.Write($buf, 0, 8192); $w.Flush()
      if ($mt) { [IO.File]::SetLastWriteTimeUtc($w.SafeFileHandle, [DateTime]::UtcNow) }; $w.Dispose()
      $w = [IO.FileStream]::new($p, 'Open', 'ReadWrite', 'ReadWrite', 1); $w.Flush($true); $w.Dispose()
      $sw.Stop(); if ($n -ge 0) { $ms[$n] = $sw.Elapsed.TotalMilliseconds }; continue
    }
    if (-not $ap) { $fs.Position = 0 }; $fs.Write($buf, 0, 8192); $fs.Flush()
    if ($mt) { [IO.File]::SetLastWriteTimeUtc($fs.SafeFileHandle, [DateTime]::UtcNow) }
    if ($ds) { $r = [PgFlush]::DataSync($fs.SafeFileHandle); if ($r -ne 0) { $st = $r } } else { $fs.Flush($true) }
    $sw.Stop(); if ($n -ge 0) { $ms[$n] = $sw.Elapsed.TotalMilliseconds }
  }
  $fs.Dispose(); Remove-Item $p -Force
  if ($st -ne 0) { Write-Host ("flush {0}: NTSTATUS 0x{1:x8}" -f $How, $st); Add "${k}_status" ('0x{0:x8}' -f $st) }
  $s = $ms | Sort-Object
  Add "${k}_ms" ('{0:N3}' -f (($ms | Measure-Object -Sum).Sum / 200))
  Add "${k}_p50" ('{0:N3}' -f $s[99]); Add "${k}_p90" ('{0:N3}' -f $s[179]); Add "${k}_max" ('{0:N3}' -f $s[199])
}

# memdump after each run: memory and the counters so far (consecutive dumps give each run's counts).
function Mem-Dump($n) { & $Runsc memdump podman-ci "$Out\mem-$Label-$n" 2>&1 | ForEach-Object { Write-Host "memdump: $_" } }
$env:RUNSC_MEM_DUMP = '1'   # memdump only acts when called (Mem-Dump)
try { Engine start } catch { Write-Host "engine start failed: $_"; exit 1 }
Remove-Item Env:RUNSC_MEM_DUMP
$url = 'unix://' + ((Get-Content "$work\sock.path") -replace '^[A-Za-z]:', '' -replace '\\', '/')
$py = 'docker.io/library/python:3.12-slim'
foreach ($i in $img, $py) {
  $t = Get-Date; & $podman --url $url pull -q $i 2>&1 | Out-Null
  Write-Host ("pull {0}: exit {1}, {2:N0} s" -f $i, $LASTEXITCODE, ((Get-Date) - $t).TotalSeconds)
}
At 'runs'
Mem-Dump main0; for ($i = 1; $i -le $Runs; $i++) { Run-App pgstart -Wall; Mem-Dump main$i }
Flush-All
for ($i = 1; $i -le $Sets; $i++) {
  At "set$i"; Win-Flush; Run-App fsync; Win-Flush; foreach ($h in "mt", "ds", "mtds", "oc", "ocmt", "ap") { Win-Flush $h }
}
At 'cpu'; for ($i = 1; $i -le 3; $i++) { Run-App cpu -image $py }
Flush-All
function Profiled($name, $cpu, $body) {
  Engine stop
  $env:GVISOR_PROFSTATS = '1'; $env:RUNSC_MEM_DUMP = '1'; if ($cpu) { $env:RUNSC_CPUPROFILE = "$Out\cpu-$Label.pprof" }
  try { Engine start } catch { Write-Host "profiled engine start failed: $_"; exit 1 }
  Remove-Item Env:GVISOR_PROFSTATS, Env:RUNSC_MEM_DUMP, Env:RUNSC_CPUPROFILE -ErrorAction SilentlyContinue
  At $name; $script:pre = "${name}_"; & $body; Flush-All; $script:pre = ''
}
if ($ProfRuns -gt 0) { Profiled 'prof' $true { Mem-Dump 0; for ($i = 1; $i -le $ProfRuns; $i++) { Run-App pgstart -Wall; Mem-Dump $i } } }
# The host calls behind guest fdatasync and fsync: an engine of its own, so its counters hold little else.
Profiled 'trace' $false { Run-App synctrace }
& $podman --url $url volume rm -f pgvol 2>&1 | Out-Null
Engine stop | Out-Null
exit 0
