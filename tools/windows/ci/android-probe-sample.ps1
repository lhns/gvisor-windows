<#
.SYNOPSIS
  Resource sampler of windows-android-probe: every -Interval seconds one CSV line in -Out
  (system commit, commit limit and peak, available RAM; private bytes, working set and CPU
  seconds of the runsc.exe processes and everything below them) until the file -Stop exists.
#>
param([Parameter(Mandatory)][string]$Out, [Parameter(Mandatory)][string]$Stop, [int]$Interval = 10)
$ErrorActionPreference = 'Continue'
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class PerfInfo {
  [StructLayout(LayoutKind.Sequential)] public struct PI {
    public uint cb; public UIntPtr CommitTotal, CommitLimit, CommitPeak, PhysicalTotal, PhysicalAvailable,
      SystemCache, KernelTotal, KernelPaged, KernelNonpaged, PageSize; public uint HandleCount, ProcessCount, ThreadCount; }
  [DllImport("psapi.dll")] static extern bool GetPerformanceInfo(out PI p, uint size);
  public static PI Get() { PI p; GetPerformanceInfo(out p, (uint)Marshal.SizeOf(typeof(PI))); return p; }
}
"@
$mb = 1MB
'time,commit_mb,commit_peak_mb,commit_limit_mb,avail_mb,tree_procs,tree_private_mb,tree_ws_mb,tree_cpu_s,max_private_mb' | Set-Content $Out
$t0 = Get-Date
while (-not (Test-Path $Stop)) {
  try {
    $p = [PerfInfo]::Get(); $ps = [double]$p.PageSize.ToUInt64()
    $all = @(Get-CimInstance Win32_Process -Property ProcessId, ParentProcessId, Name)
    $ids = [System.Collections.Generic.HashSet[int]]::new()
    foreach ($r in $all) { if ($r.Name -eq 'runsc.exe') { [void]$ids.Add([int]$r.ProcessId) } }
    do { $n = $ids.Count; foreach ($r in $all) { if ($ids.Contains([int]$r.ParentProcessId)) { [void]$ids.Add([int]$r.ProcessId) } } } while ($ids.Count -ne $n)
    $priv = 0.0; $ws = 0.0; $cpu = 0.0; $max = 0.0
    foreach ($q in (Get-Process -Id @($ids) -ErrorAction SilentlyContinue)) {
      $priv += $q.PrivateMemorySize64; $ws += $q.WorkingSet64; if ($q.PrivateMemorySize64 -gt $max) { $max = $q.PrivateMemorySize64 }
      try { $cpu += $q.TotalProcessorTime.TotalSeconds } catch {}
    }
    '{0:F1},{1:F0},{2:F0},{3:F0},{4:F0},{5},{6:F0},{7:F0},{8:F1},{9:F0}' -f ((Get-Date) - $t0).TotalSeconds,
      ([double]$p.CommitTotal.ToUInt64() * $ps / $mb), ([double]$p.CommitPeak.ToUInt64() * $ps / $mb), ([double]$p.CommitLimit.ToUInt64() * $ps / $mb),
      ([double]$p.PhysicalAvailable.ToUInt64() * $ps / $mb), $ids.Count, ($priv / $mb), ($ws / $mb), $cpu, ($max / $mb) |
      Add-Content $Out
  } catch { Add-Content $Out "# $($_.Exception.Message)" }
  Start-Sleep -Seconds $Interval
}
