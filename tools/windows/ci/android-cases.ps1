<#
.SYNOPSIS
  The Android gates under runsc.exe (windows-android.yml): every case of
  $Work\cases.json in each leg, as "runsc run" of an OCI bundle shaped like
  `docker run --privileged ubuntu:24.04` with $Work\rootfs.erofs as its root.
  A case passes on exit 0 (or 77, skip) and, if it lists them, when its output
  matches every "want" and no "deny" regexp, and its Sentry log holds no
  netstack defect it does not list (ADR 0087). Writes $Work\summary.{txt,md} and,
  per case, $Work\c\<leg>\<case>\{out,err,debug}.txt. Exit 1 if any case fails.
  The smoke case runs first in each leg; if it fails, the leg is skipped.
#>
param([string]$Work = 'C:\ci\work', [string]$Legs = 'native,rewrite,rewrite-fxsave', [string]$Only = '',
  [int]$TimeoutSeconds = 120, [string]$Runsc = 'C:\ci\bin\runsc.exe')
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'leg.ps1')

$cases = @(Get-Content -Raw (Join-Path $Work 'cases.json') | ConvertFrom-Json)
if ($Only) { $cases = @($cases | Where-Object { $_.n -match $Only -or $_.n -eq 'p/smoke' }) }
# smoke first: a broken harness shows there, not as every case timing out.
$cases = @($cases | Where-Object { $_.n -eq 'p/smoke' }) + @($cases | Where-Object { $_.n -ne 'p/smoke' })
$image = Join-Path $Work 'rootfs.erofs'

# What docker --privileged grants: every capability, no masked paths.
$caps = @('CHOWN', 'DAC_OVERRIDE', 'DAC_READ_SEARCH', 'FOWNER', 'FSETID', 'KILL', 'SETGID', 'SETUID', 'SETPCAP',
  'LINUX_IMMUTABLE', 'NET_BIND_SERVICE', 'NET_BROADCAST', 'NET_ADMIN', 'NET_RAW', 'IPC_LOCK', 'IPC_OWNER', 'SYS_MODULE',
  'SYS_RAWIO', 'SYS_CHROOT', 'SYS_PTRACE', 'SYS_PACCT', 'SYS_ADMIN', 'SYS_BOOT', 'SYS_NICE', 'SYS_RESOURCE', 'SYS_TIME',
  'SYS_TTY_CONFIG', 'MKNOD', 'LEASE', 'AUDIT_WRITE', 'AUDIT_CONTROL', 'SETFCAP', 'MAC_OVERRIDE', 'MAC_ADMIN', 'SYSLOG',
  'WAKE_ALARM', 'BLOCK_SUSPEND', 'AUDIT_READ', 'PERFMON', 'BPF', 'CHECKPOINT_RESTORE') | ForEach-Object { "CAP_$_" }

function Write-Bundle([string]$dir, [string[]]$argv) {
  $spec = [ordered]@{
    ociVersion = '1.0.2'
    process    = [ordered]@{
      terminal = $false; user = @{ uid = 0; gid = 0 }; args = $argv; cwd = '/'
      env = @('PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'HOME=/root')
      capabilities = [ordered]@{ bounding = $caps; effective = $caps; permitted = $caps; inheritable = $caps }
    }
    root       = @{ path = $image; readonly = $false }
    hostname   = 'parity'
    mounts     = @(
      @{ destination = '/proc'; type = 'proc'; source = 'proc'; options = @('nosuid', 'noexec', 'nodev') },
      @{ destination = '/dev'; type = 'tmpfs'; source = 'tmpfs'; options = @('nosuid', 'strictatime', 'mode=755', 'size=65536k') },
      @{ destination = '/dev/pts'; type = 'devpts'; source = 'devpts'; options = @('nosuid', 'noexec', 'newinstance', 'ptmxmode=0666', 'mode=0620', 'gid=5') },
      @{ destination = '/sys'; type = 'sysfs'; source = 'sysfs'; options = @('nosuid', 'noexec', 'nodev', 'rw') },
      @{ destination = '/sys/fs/cgroup'; type = 'cgroup'; source = 'cgroup'; options = @('rw', 'nosuid', 'noexec', 'nodev', 'relatime') },
      @{ destination = '/dev/mqueue'; type = 'mqueue'; source = 'mqueue'; options = @('nosuid', 'noexec', 'nodev') },
      @{ destination = '/dev/shm'; type = 'tmpfs'; source = 'shm'; options = @('nosuid', 'noexec', 'nodev', 'mode=1777', 'size=65536k') }
    )
    linux      = @{ namespaces = @(@{ type = 'pid' }, @{ type = 'network' }, @{ type = 'ipc' }, @{ type = 'uts' }, @{ type = 'mount' }, @{ type = 'cgroup' }) }
  }
  New-Item -ItemType Directory -Force $dir | Out-Null
  $spec | ConvertTo-Json -Depth 10 | Set-Content -Encoding utf8NoBOM (Join-Path $dir 'config.json')
}

# Run-Case: the exit code of runsc (124 on timeout, the process tree killed).
function Run-Case($c, [string]$dir, [string]$id) {
  Write-Bundle $dir @($c.args)
  $a = @("--root=$Work\state", '--debug', "--debug-log=$dir\debug.txt") + @($c.flags) + @('run', '-bundle', $dir, $id)
  $p = Start-Process -FilePath $Runsc -ArgumentList $a -NoNewWindow -PassThru `
    -RedirectStandardOutput "$dir\out.txt" -RedirectStandardError "$dir\err.txt" -RedirectStandardInput "$Work\empty"
  $null = $p.Handle # (or ExitCode stays empty)
  if (-not $p.WaitForExit($TimeoutSeconds * 1000)) {
    $p.Kill($true); $p.WaitForExit(); return 124
  }
  return $p.ExitCode
}

Set-Content -LiteralPath "$Work\empty" -Value '' -NoNewline
$res = [ordered]@{}; $legList = @($Legs -split '[, ]+' | Where-Object { $_ }); $bad = 0; $i = 0
$sw = [Diagnostics.Stopwatch]::StartNew()
foreach ($leg in $legList) {
  Set-Leg $leg
  $legStart = $sw.Elapsed
  foreach ($c in $cases) {
    $safe = $c.n -replace '[^A-Za-z0-9_.-]', '_'
    $dir = Join-Path $Work "c\$leg\$safe"
    $t0 = $sw.Elapsed
    $rc = Run-Case $c $dir "c$i"; $i++
    $out = (Get-Content -Raw "$dir\out.txt" -ErrorAction SilentlyContinue) + (Get-Content -Raw "$dir\err.txt" -ErrorAction SilentlyContinue)
    if ($null -eq $out) { $out = '' }
    $w = switch ($rc) { 0 { 'pass' } 77 { 'skip' } 124 { 'timeout' } default { "fail($rc)" } }
    if ($c.want -or $c.deny) {
      $miss = @($c.want | Where-Object { $_ -and $out -notmatch $_ }) + @($c.deny | Where-Object { $_ -and $out -match $_ })
      if ($miss.Count -and $w -in 'pass', 'skip') { $w = 'fail(output)' }
    }
    # ADR 0087: a netstack defect in the Sentry log that the case does not list
    # (// parity-defects:) fails it, as in test/parity/run.sh.
    if (Test-Path "$dir\debug.txt") {
      $sites = @(Select-String -Path "$dir\debug.txt" -Pattern 'netstack defect ([a-z0-9_]+) ' -AllMatches |
          ForEach-Object { $_.Matches } | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique |
          Where-Object { $_ -notin @($c.defects) })
      if ($sites.Count) { $w = "defect($($sites -join ','))" }
    }
    if ($w -notin 'pass', 'skip') { $bad = 1 }
    if (-not $res.Contains($c.n)) { $res[$c.n] = [ordered]@{} }
    $res[$c.n][$leg] = $w
    Write-Host ("CASE {0,-16} {1,-36} {2,6:n1}s  {3}" -f $leg, $c.n, ($sw.Elapsed - $t0).TotalSeconds, $w)
    $keep = $c.n -like 'b*' -or $w -notin 'pass', 'skip'
    if ($w -notin 'pass', 'skip') {
      # All of a short output; of a long one the head, every FAIL line (a case reports each check) and the tail, so no
      # failing check is cut away.
      Write-Host "----- $leg $($c.n) ($w)"
      $ls = @($out -split "`n")
      if ($ls.Count -le 200) { Write-Host ($ls -join "`n") } else {
        $mid = @($ls[40..($ls.Count - 61)] | Where-Object { $_ -match 'FAIL' })
        Write-Host (@($ls[0..39]) + "... $($ls.Count - 100) lines cut, of them $($mid.Count) FAIL lines (first 200):" + @($mid | Select-Object -First 200) + '...' + @($ls[($ls.Count - 60)..($ls.Count - 1)]) -join "`n")
      }
    }
    # The debug log only where it is evidence (binder, failures), at most 20 MB.
    $dl = "$dir\debug.txt"
    if (Test-Path $dl) {
      if (-not $keep) { Remove-Item $dl }
      elseif ((Get-Item $dl).Length -gt 20MB) { $fs = [IO.File]::Open($dl, 'Open', 'ReadWrite'); $fs.SetLength(20MB); $fs.Close() }
    }
    if ($c.n -eq 'p/smoke' -and $w -ne 'pass') { Write-Host "##### smoke failed in leg $leg, the leg is skipped"; break }
  }
  "##### leg $leg took {0:n0}s" -f ($sw.Elapsed - $legStart).TotalSeconds | Write-Host
}
$lines = @(('{0,-36} ' -f 'case') + (($legList | ForEach-Object { '{0,-16}' -f $_ }) -join ' '))
$md = @("| case | $($legList -join ' | ') |", "|---|$((@($legList | ForEach-Object { '---' })) -join '|')|")
foreach ($n in $res.Keys) {
  $row = @($legList | ForEach-Object { if ($res[$n].Contains($_)) { $res[$n][$_] } else { '-' } })
  $lines += ('{0,-36} ' -f $n) + (($row | ForEach-Object { '{0,-16}' -f $_ }) -join ' ')
  $md += "| $n | $($row -join ' | ') |"
}
$lines += "total {0:n0}s" -f $sw.Elapsed.TotalSeconds
$lines | Set-Content "$Work\summary.txt"; $md | Set-Content "$Work\summary.md"
$lines | Write-Host
exit $bad
