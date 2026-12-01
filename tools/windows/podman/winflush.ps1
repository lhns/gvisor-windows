# A plain Windows durable write on the disk of the engine's volumes (docs/results/3b-stage2-pg-start-fsync.md),
# dot-sourced by pgstart-run.ps1 and apps-run.ps1 so both measure the flush the same way. The caller defines $work
# (its engine folder; $work\storage is /var/lib/containers), $Warm (discarded warm-up ops) and Add(name, value).
#
# Win-Flush [$How]: one set, $Warm warm-up ops then 200 x (write 8 KiB at offset 0 of a file preallocated to 16 MiB,
# FileStream.Flush($true)), each op timed; adds win_flush<How>_ms (the set mean, the statistic pg_test_fsync reports),
# _p50, _p90 and _max. $How: '' FlushFileBuffers; 'mt' also sets the write time before each flush, as the Sentry does
# on every write to a cache=watched mount (winhost noteOwnWrite); 'ds' / 'mtds' the same with the data-sync flush;
# 'oc' / 'ocmt' open and close a handle for the write and another for the flush, as winhost WriteAt and Sync do;
# 'ap' appends to a new file instead (each flush also commits a size change).

# NtFlushBuffersFileEx with FLUSH_FLAGS_FILE_DATA_SYNC_ONLY (4): the fdatasync of NTFS (data and the metadata needed
# to read it back).
if (-not ('PgFlush' -as [type])) {
  Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class PgFlush {
  [StructLayout(LayoutKind.Sequential)] struct Iosb { public IntPtr Status; public IntPtr Info; }
  [DllImport("ntdll.dll")] static extern int NtFlushBuffersFileEx(IntPtr h, uint flags, IntPtr p, uint n, out Iosb io);
  public static int DataSync(Microsoft.Win32.SafeHandles.SafeFileHandle h) { Iosb io; return NtFlushBuffersFileEx(h.DangerousGetHandle(), 4, IntPtr.Zero, 0, out io); }
  // SetFileTime, as File.SetLastWriteTimeUtc(SafeFileHandle) is missing from Windows PowerShell 5.1.
  [DllImport("kernel32.dll")] static extern bool SetFileTime(IntPtr h, IntPtr c, IntPtr a, ref long w);
  public static void SetMtime(Microsoft.Win32.SafeHandles.SafeFileHandle h) { long ft = DateTime.UtcNow.ToFileTimeUtc(); SetFileTime(h.DangerousGetHandle(), IntPtr.Zero, IntPtr.Zero, ref ft); }
}
'@
}
function Win-Flush($How = '') {
  $p = "$work\storage\flush-test.tmp"; $buf = New-Object byte[] 8192; $k = "win_flush$How"
  $fs = [IO.FileStream]::new($p, 'Create', 'ReadWrite', 'ReadWrite', 8192); $ap = $How -eq 'ap'; if (-not $ap) { $fs.SetLength(16MB) }; $fs.Flush($true)
  $ms = New-Object double[] 200; $sw = [Diagnostics.Stopwatch]::new(); $mt = $How -like '*mt*'; $ds = $How -like '*ds'; $oc = $How -like 'oc*'; $st = 0
  for ($n = -$Warm; $n -lt 200; $n++) {
    $sw.Restart()
    if ($oc) {  # as winhost: a handle of its own for the write and for the flush
      $w = [IO.FileStream]::new($p, 'Open', 'ReadWrite', 'ReadWrite', 1); $w.Write($buf, 0, 8192); $w.Flush()
      if ($mt) { [PgFlush]::SetMtime($w.SafeFileHandle) }; $w.Dispose()
      $w = [IO.FileStream]::new($p, 'Open', 'ReadWrite', 'ReadWrite', 1); $w.Flush($true); $w.Dispose()
      $sw.Stop(); if ($n -ge 0) { $ms[$n] = $sw.Elapsed.TotalMilliseconds }; continue
    }
    if (-not $ap) { $fs.Position = 0 }; $fs.Write($buf, 0, 8192); $fs.Flush()
    if ($mt) { [PgFlush]::SetMtime($fs.SafeFileHandle) }
    if ($ds) { $r = [PgFlush]::DataSync($fs.SafeFileHandle); if ($r -ne 0) { $st = $r } } else { $fs.Flush($true) }
    $sw.Stop(); if ($n -ge 0) { $ms[$n] = $sw.Elapsed.TotalMilliseconds }
  }
  $fs.Dispose(); Remove-Item $p -Force
  if ($st -ne 0) { Write-Host ("flush {0}: NTSTATUS 0x{1:x8}" -f $How, $st); Add "${k}_status" ('0x{0:x8}' -f $st) }
  $s = $ms | Sort-Object
  Add "${k}_ms" (([double](($ms | Measure-Object -Sum).Sum / 200)).ToString('F3', [cultureinfo]::InvariantCulture))
  Add "${k}_p50" (([double]$s[99]).ToString('F3', [cultureinfo]::InvariantCulture)); Add "${k}_p90" (([double]$s[179]).ToString('F3', [cultureinfo]::InvariantCulture)); Add "${k}_max" (([double]$s[199]).ToString('F3', [cultureinfo]::InvariantCulture))
}
