# Windows half of the Java speed diagnosis (docs/results/3a-java-speed-diagnosis.md), as the standard CI user: each step
# of step.sh in its own `runsc.exe run` on the javaprof erofs root, with GVISOR_PROFSTATS=1, so every JVM run gets its
# own counters (debug events by kind, W^X copies, MapFile, syscalls). A step is name:variant[:flags] with flags
# joined by '+': warm (see step.sh), noprof (a control run without GVISOR_PROFSTATS), wx<bytes> (WINSTUB_WXWINDOW
# for this step). Writes
# <Out>\<mode>\<step>.{out,err} and appends "JP <mode> <step> <ms>" lines to <Out>\jp-windows.txt.
# $env:JAVAPROF_EXTRA: comma list of K=V set for runsc.exe (diagnostic WINSTUB_ variables).
param([Parameter(Mandatory)][string]$Runsc, [Parameter(Mandatory)][string]$Image, [Parameter(Mandatory)][string]$Work,
  [Parameter(Mandatory)][string]$Out, [Parameter(Mandatory)][string]$Modes, [Parameter(Mandatory)][string]$Steps,
  [string]$CpuProfile = 'javac:base:warm')
$ErrorActionPreference = 'Continue'
foreach ($kv in ("$env:JAVAPROF_EXTRA" -split ',' | Where-Object { $_ })) { $k, $v = $kv -split '=', 2; Set-Item "Env:$k" $v; Write-Host "env $k=$v" }
$mounts = @(
  @{ destination = '/proc'; type = 'proc'; source = 'proc' },
  @{ destination = '/dev'; type = 'tmpfs'; source = 'tmpfs'; options = @('nosuid', 'mode=755', 'size=65536k') },
  @{ destination = '/dev/pts'; type = 'devpts'; source = 'devpts'; options = @('nosuid', 'noexec', 'newinstance', 'ptmxmode=0666', 'mode=0620') },
  @{ destination = '/dev/shm'; type = 'tmpfs'; source = 'shm'; options = @('nosuid', 'noexec', 'nodev', 'mode=1777', 'size=65536k') },
  @{ destination = '/sys'; type = 'sysfs'; source = 'sysfs'; options = @('nosuid', 'noexec', 'nodev', 'ro') },
  @{ destination = '/tmp'; type = 'tmpfs'; source = 'tmpfs'; options = @('mode=1777') })
$devices = @(
  @{ path = '/dev/null'; type = 'c'; major = 1; minor = 3; fileMode = 438; uid = 0; gid = 0 },
  @{ path = '/dev/zero'; type = 'c'; major = 1; minor = 5; fileMode = 438; uid = 0; gid = 0 },
  @{ path = '/dev/random'; type = 'c'; major = 1; minor = 8; fileMode = 438; uid = 0; gid = 0 },
  @{ path = '/dev/urandom'; type = 'c'; major = 1; minor = 9; fileMode = 438; uid = 0; gid = 0 })
$n = 0
foreach ($mode in ($Modes -split ',' | Where-Object { $_ })) {
  Remove-Item Env:WINSTUB_FPMODE -ErrorAction SilentlyContinue
  $env:WINSTUB_FSMODE = if ($mode -eq 'native') { 'native' } else { 'rewrite' }
  if ($mode -eq 'rewrite-fxsave') { $env:WINSTUB_FPMODE = 'fxsave' }
  $od = New-Item -ItemType Directory -Force (Join-Path $Out $mode)
  foreach ($s in ($Steps -split ',')) {
    $name, $variant, $flags = $s -split ':', 3
    if (-not $variant) { $variant = 'base' }
    $fl = "$flags" -split '\+'
    if ($fl -contains 'noprof') { Remove-Item Env:GVISOR_PROFSTATS -ErrorAction SilentlyContinue } else { $env:GVISOR_PROFSTATS = '1' }
    $warm = if ($fl -contains 'warm') { 'warm' } else { '' }
    $wx = $fl | Where-Object { $_ -match '^wx\d+$' } | Select-Object -First 1
    if ($wx) { $env:WINSTUB_WXWINDOW = $wx.Substring(2) } elseif ("$env:JAVAPROF_EXTRA" -notmatch 'WINSTUB_WXWINDOW') { Remove-Item Env:WINSTUB_WXWINDOW -ErrorAction SilentlyContinue }
    $n++
    $bundle = New-Item -ItemType Directory -Force (Join-Path $Work "b$n")
    $spec = [ordered]@{
      ociVersion = '1.0.2'
      process    = [ordered]@{ terminal = $false; user = @{ uid = 0; gid = 0 }; args = @('sh', '/jp/step.sh', $name, $variant, $warm)
        env = @('PATH=/opt/java/openjdk/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'HOME=/root', 'JAVA_HOME=/opt/java/openjdk', 'LANG=en_US.UTF-8'); cwd = '/' }
      root       = @{ path = $Image; readonly = $false }
      hostname   = 'javaprof'
      mounts     = $mounts
      linux      = [ordered]@{ namespaces = @(@{ type = 'pid' }, @{ type = 'network' }, @{ type = 'ipc' }, @{ type = 'uts' }, @{ type = 'mount' }); devices = $devices }
      annotations = @{ 'dev.gvisor.windows.rootfs-options' = 'file-mode=0755,dir-mode=0755' }
    }
    $spec | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $bundle 'config.json') -Encoding ascii
    $tag = ('{0:D2}-' -f $n) + ($s -replace '[:+]', '-')
    if ($s -eq $CpuProfile) { $env:RUNSC_CPUPROFILE = Join-Path $od "$tag.pprof" } else { Remove-Item Env:RUNSC_CPUPROFILE -ErrorAction SilentlyContinue }
    $t = Get-Date
    $p = Start-Process -FilePath $Runsc -ArgumentList @('--network=windows-nat', '--overlay2=root:memory', 'run', '-bundle', $bundle.FullName, "jp$n") -PassThru -NoNewWindow `
      -RedirectStandardOutput (Join-Path $od "$tag.out") -RedirectStandardError (Join-Path $od "$tag.err")
    if (-not $p.WaitForExit(600000)) { & taskkill /PID $p.Id /T /F *> $null; $p.WaitForExit(30000) | Out-Null; Write-Host "$mode $tag killed after 600 s" }
    $wall = ((Get-Date) - $t).TotalSeconds
    $r = Select-String -Path (Join-Path $od "$tag.out") -Pattern '^RESULT \S+ (.*)$' | Select-Object -First 1
    $v = if ($r) { $r.Matches[0].Groups[1].Value } else { 'fail' }
    "JP $mode $s $v wall=$('{0:N1}' -f $wall)" | Tee-Object -Append (Join-Path $Out 'jp-windows.txt')
    Select-String -Path (Join-Path $od "$tag.out") -Pattern '^(OUT|NOTE)' | ForEach-Object { "  $($_.Line)" }
    Remove-Item -Recurse -Force $bundle -ErrorAction SilentlyContinue
  }
}
exit 0
