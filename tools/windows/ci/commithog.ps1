<#
.SYNOPSIS
  One run of ADR 0074's hog test: commitchurn under sentryguest -commit-floor and a
  commithog, both in a job object with a 3 GiB job memory limit. Prints one summary
  line (arm, mode, PASS or FAILED, the commitchurn line, the floor's counters, the
  hog's peak) and the logs; sets the exit code to 0 either way (a diagnostic).
  Run from the directory with sentryguest.exe, commithog.exe and out\commitchurn.
.PARAMETER Arm
  none (floor 640 MiB, no reserve), heap (floor 640, in-heap reserve 128) or floor768.
#>
param([Parameter(Mandatory)][ValidateSet('none', 'heap', 'floor768')][string]$Arm,
      [Parameter(Mandatory)][ValidateSet('once', 'greedy')][string]$Mode,
      [string]$Log = 'commithog.txt', [int]$LimitMB = 3072)
$ErrorActionPreference = 'Stop'
$dir = "commithog-$Arm-$Mode"
Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
New-Item -ItemType Directory $dir | Out-Null

Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class HogJob {
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern IntPtr CreateJobObject(IntPtr attrs, string name);
  [DllImport("kernel32.dll")] static extern bool SetInformationJobObject(IntPtr job, int infoClass, IntPtr info, int len);
  [DllImport("kernel32.dll")] static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
  [StructLayout(LayoutKind.Sequential)] struct Basic {
    public long PerProcessUserTimeLimit, PerJobUserTimeLimit; public uint LimitFlags;
    public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize; public uint ActiveProcessLimit;
    public UIntPtr Affinity; public uint PriorityClass, SchedulingClass;
  }
  [StructLayout(LayoutKind.Sequential)] struct Io { public ulong A, B, C, D, E, F; }
  [StructLayout(LayoutKind.Sequential)] struct Ext {
    public Basic BasicLimitInformation; public Io IoInfo;
    public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
  }
  // Create returns a job whose processes together may commit at most limit bytes; it kills them when closed.
  public static IntPtr Create(ulong limit) {
    IntPtr job = CreateJobObject(IntPtr.Zero, null);
    if (job == IntPtr.Zero) throw new Exception("CreateJobObject failed: " + Marshal.GetLastWin32Error());
    Ext e = new Ext();
    e.BasicLimitInformation.LimitFlags = 0x200 | 0x2000; // JOB_MEMORY | KILL_ON_JOB_CLOSE
    e.JobMemoryLimit = (UIntPtr)limit;
    IntPtr p = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Ext)));
    Marshal.StructureToPtr(e, p, false);
    bool ok = SetInformationJobObject(job, 9, p, Marshal.SizeOf(typeof(Ext)));
    Marshal.FreeHGlobal(p);
    if (!ok) throw new Exception("SetInformationJobObject failed: " + Marshal.GetLastWin32Error());
    return job;
  }
  public static void Assign(IntPtr job, IntPtr process) {
    if (!AssignProcessToJobObject(job, process)) throw new Exception("AssignProcessToJobObject failed: " + Marshal.GetLastWin32Error());
  }
}
"@

switch ($Arm) {
  'none' { $env:RUNSC_COMMIT_FLOOR_MB = '640'; $env:RUNSC_COMMIT_RESERVE_MB = '0' }
  'heap' { $env:RUNSC_COMMIT_FLOOR_MB = '640'; $env:RUNSC_COMMIT_RESERVE_MB = '128' }
  'floor768' { $env:RUNSC_COMMIT_FLOOR_MB = '768'; $env:RUNSC_COMMIT_RESERVE_MB = '0' }
}

# The inner script starts sentryguest, and 5 s later commithog, so that the program that holds the commit
# arrives while the guests run. It is assigned to the job at once, before it starts any process of its own
# (a pwsh takes far longer to start than the call), and its children belong to the job from their creation.
$inner = Join-Path $dir 'inner.ps1'
@'
param($Dir, $Mode)
$sg = Start-Process (Join-Path $PWD 'sentryguest.exe') -ArgumentList '-commit-floor', '-timeout=180s', 'out/commitchurn', '60' -PassThru -NoNewWindow `
  -RedirectStandardOutput "$Dir/sg.out" -RedirectStandardError "$Dir/sg.err"
$null = $sg.Handle
Start-Sleep -Seconds 5
$hog = Start-Process (Join-Path $PWD 'commithog.exe') -ArgumentList '-mode', $Mode, '-for', '70s' -PassThru -NoNewWindow -RedirectStandardOutput "$Dir/hog.out" -RedirectStandardError "$Dir/hog.err"
$null = $hog.Handle
if (-not $sg.WaitForExit(200000)) { Stop-Process -Id $sg.Id -Force; "sentryguest did not exit" | Out-File "$Dir/timeout.txt" }
if (-not $hog.WaitForExit(120000)) { Stop-Process -Id $hog.Id -Force }
"$($sg.ExitCode)" | Out-File "$Dir/sg.code" -Encoding ascii
"$($hog.ExitCode)" | Out-File "$Dir/hog.code" -Encoding ascii
'@ | Set-Content $inner -Encoding utf8

$job = [HogJob]::Create([uint64]$LimitMB * 1MB)
$pwsh = (Get-Process -Id $PID).Path
$p = Start-Process $pwsh -ArgumentList '-NoProfile', '-File', $inner, $dir, $Mode -PassThru -NoNewWindow
[HogJob]::Assign($job, $p.Handle)
$null = $p.WaitForExit(400000)
if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }

function Read-Text($f) { if (Test-Path $f) { Get-Content -Raw $f } else { '' } }
$sgOut = Read-Text "$dir/sg.out"; $sgErr = Read-Text "$dir/sg.err"; $hogOut = Read-Text "$dir/hog.out"
$code = (Read-Text "$dir/sg.code").Trim()
$churn = if ($sgOut -match '(commitchurn done[^\r\n]*)') { $Matches[1] } else { 'no "commitchurn done"' }
$stats = if ($sgErr -match '(commit floor: crossings[^\r\n]*)') { $Matches[1] } else { 'no commit floor counters' }
$peak = if ($hogOut -match 'done, peak (\d+) MB') { "$($Matches[1]) MB" } elseif ($hogOut -match 'after the first phase, peak (\d+) MB') { "$($Matches[1]) MB (first phase)" } elseif ($hogOut -match 'holds (\d+) MB after the first phase') { "$($Matches[1]) MB (first phase)" } else { 'unknown' }
$bad = @()
if ($code -ne '0') { $bad += "sentryguest exit '$code'" }
if ($sgOut -notmatch 'commitchurn done') { $bad += 'no commitchurn done' }
if (($sgOut + $sgErr + (Read-Text "$dir/hog.err")) -match 'fatal error: out of memory|errno=1455') { $bad += 'out of memory (errno 1455)' }
$result = if ($bad) { "FAILED ($($bad -join ', '))" } else { 'PASS' }
$jobLine = if ($sgErr -match "job memory limit $LimitMB MB") { "job limit $LimitMB MB seen by the monitor" } else { "FAILED: the monitor did not log 'job memory limit $LimitMB MB'" }

$out = @("===== commithog $Arm $Mode : $result", "--- sentryguest stdout", $sgOut, "--- sentryguest stderr", $sgErr, "--- commithog", $hogOut, (Read-Text "$dir/hog.err"))
$out | Out-File $Log -Append -Encoding utf8
"COMMITHOG $Arm $Mode : $result | $churn | $stats | hog peak $peak | $jobLine"
"COMMITHOG $Arm $Mode : $result | $churn | $stats | hog peak $peak | $jobLine" | Out-File $Log -Append -Encoding utf8
exit 0
