<#
.SYNOPSIS
  Boots redroid under runsc.exe and captures what test/android-probe captures
  (windows-android-probe.yml). Run as the standard user (one script: the control pipe is
  per user, so create, start, exec and kill must all come from it). Everything goes to
  $Work\out; exit 0 unless the harness itself failed (a boot that stops is a finding).
.PARAMETER Work   has rootfs.erofs and config.json (the capture of docker's spec, root.path = @ROOTFS@)
.PARAMETER Probe  folder with inside.sh, stream.sh and winprobe-docker.sh
.PARAMETER Trace  strace: --debug with --strace of android-probe.yml's syscalls; debug: --debug without strace (the
  platform's log lines); none: timing mode (no debug log)
#>
param([string]$Work = 'C:\ci\work', [Parameter(Mandatory)][string]$Leg, [int]$Minutes = 20,
  [ValidateSet('strace', 'debug', 'none')][string]$Trace = 'strace', [string]$Runsc = 'C:\ci\bin\runsc.exe',
  [string]$Probe = 'C:\ci\bin\probe', [string]$BindProp = '0')
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'leg.ps1')
Set-Leg $Leg

$out = "$Work\out"; $dbg = "$out\debug"; $state = "$Work\state"; $bundle = "$Work\bundle"; $shim = "$Work\shim"; $tmp = "$Work\tmp"
New-Item -ItemType Directory -Force $out, "$out\inside", "$out\inside-mid", $dbg, $state, $bundle, $shim, $tmp | Out-Null
Set-Content -LiteralPath "$Work\empty" -Value '' -NoNewline
$bash = 'C:\Program Files\Git\bin\bash.exe'
$APATH = '/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin'
$SC = 'execve,execveat,write,writev,openat,mkdirat,fchownat,mount,umount2,reboot,ioctl,socket,connect,bind,mknodat,fsetxattr,setxattr,lsetxattr,memfd_create,fcntl,bpf,perf_event_open,userfaultfd,unshare,setns,keyctl,symlinkat,pivot_root,exit_group,kill,tgkill,prctl,capset,setsockopt,sendmsg,sendto,recvmsg'
$id = 'rd'
$sw = [Diagnostics.Stopwatch]::StartNew()
function Say([string]$m) { Write-Host ('[{0,7:F1}s] {1}' -f $sw.Elapsed.TotalSeconds, $m) }
function Fwd([string]$p) { $p -replace '\\', '/' }

# Run a program with a time limit (the tree is killed on expiry: 124); output to files.
function Invoke-Timed([string]$exe, [string[]]$a, [int]$secs, [string]$o, [string]$e) {
  # (Start-Process joins an array unquoted: quote what has spaces or quotes)
  $a = @($a | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } })
  $p = Start-Process -FilePath $exe -ArgumentList $a -NoNewWindow -PassThru -RedirectStandardOutput $o -RedirectStandardError $e -RedirectStandardInput "$Work\empty"
  $null = $p.Handle # (or ExitCode stays empty)
  if (-not $p.WaitForExit($secs * 1000)) { $p.Kill($true); $p.WaitForExit(); return 124 }
  return $p.ExitCode
}
# runsc with only --root (not the debug flags: those are for the sandbox, which create hands them to).
function Rs([string[]]$a, [int]$secs = 60) {
  $rc = Invoke-Timed $Runsc (@("--root=$state") + $a) $secs "$tmp\o.txt" "$tmp\e.txt"
  [pscustomobject]@{ Rc = $rc; Out = [string](Get-Content -Raw "$tmp\o.txt"); Err = [string](Get-Content -Raw "$tmp\e.txt") }
}
function Get-Status { $r = Rs @('state', $id) 20; if ($r.Out -match '"status":\s*"(\w+)"') { $Matches[1] } else { 'gone' } }
# init's reboot(2), seen in the debug log (trace=strace only: with trace=none there is no log, so a fatal init
# path shows as a timeout). Reads from a byte offset, keeps the last 40 lines; on a match returns them.
$script:logOff = 0L; $script:logTail = [Collections.Generic.Queue[string]]::new(); $script:logPart = ''
function Find-Reboot {
  $f = "$dbg\debug.log"
  if ($Trace -eq 'none' -or -not (Test-Path $f)) { return $null }
  try {
    $fs = [IO.File]::Open($f, 'Open', 'Read', 'ReadWrite,Delete')
    try {
      if ($fs.Length -le $script:logOff) { return $null }
      [void]$fs.Seek($script:logOff, 'Begin')
      $buf = New-Object byte[] ([int][Math]::Min(64MB, $fs.Length - $script:logOff))
      $n = $fs.Read($buf, 0, $buf.Length); $script:logOff += $n
    } finally { $fs.Dispose() }
  } catch { return $null }
  $lines = ($script:logPart + [Text.Encoding]::UTF8.GetString($buf, 0, $n)) -split "`n"
  $script:logPart = $lines[-1]
  for ($i = 0; $i -lt $lines.Count - 1; $i++) {
    $l = $lines[$i]; $script:logTail.Enqueue($l); if ($script:logTail.Count -gt 41) { [void]$script:logTail.Dequeue() }
    if ($l -match ' [EX] reboot\(|\bW\d{4}\b.*reboot') { return @($script:logTail) }
  }
  return $null
}
function Start-Bash([string[]]$a, [string]$name) {
  Start-Process -FilePath $bash -ArgumentList $a -NoNewWindow -PassThru -RedirectStandardOutput "$out\$name.out" -RedirectStandardError "$out\$name.err" -RedirectStandardInput "$Work\empty"
}

# What this runner is.
$cs = Get-CimInstance Win32_ComputerSystem; $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
@("cpu: $($cpu.Name)", "logical CPUs: $($cs.NumberOfLogicalProcessors)", ('RAM: {0:F1} GiB' -f ($cs.TotalPhysicalMemory / 1GB)),
  "leg: $Leg  trace: $Trace  minutes: $Minutes", "os: $([Environment]::OSVersion.VersionString)",
  "env: WINSTUB_FSMODE=$env:WINSTUB_FSMODE WINSTUB_FPMODE=$env:WINSTUB_FPMODE WINSTUB_SANDBOX=$env:WINSTUB_SANDBOX",
  "image: $((Get-Item "$Work\rootfs.erofs").Length) bytes") | Tee-Object "$out\runner.txt" | Write-Host
& $Runsc --version | Add-Content "$out\runner.txt"

# The bundle: docker's spec with the erofs image as its root.
$img = (Get-Item "$Work\rootfs.erofs").FullName
$esc = ($img | ConvertTo-Json -Compress).Trim('"')
$cfg = (Get-Content -Raw "$Work\config.json").Replace('@ROOTFS@', $esc)
if ($BindProp -eq '1') {
  # A read-only bind mount of one host file over a file of the erofs root (JIT off through /system/build.prop).
  $o = $cfg | ConvertFrom-Json -Depth 50
  $o.mounts += [pscustomobject]@{ destination = '/system/build.prop'; type = 'bind'; source = "$Work\build.prop.nojit"; options = @('rbind', 'ro') }
  $cfg = $o | ConvertTo-Json -Depth 50
}
$cfg | Set-Content -Encoding utf8NoBOM "$bundle\config.json"

# The docker shim for inside.sh and stream.sh.
Copy-Item "$Probe\winprobe-docker.sh" "$shim\docker"
$env:WINPROBE_RUNSC = Fwd $Runsc; $env:WINPROBE_ROOT = Fwd $state
$env:MSYS_NO_PATHCONV = '1'; $env:MSYS2_ARG_CONV_EXCL = '*'
$env:PATH = "$shim;" + $env:PATH

# Sampler.
$stopFile = "$Work\sample.stop"; Remove-Item $stopFile -ErrorAction SilentlyContinue
$pwsh = (Get-Process -Id $PID).Path
$sampler = Start-Process -FilePath $pwsh -PassThru -NoNewWindow -ArgumentList @('-NoProfile', '-File', "$PSScriptRoot\android-probe-sample.ps1", '-Out', "$out\resources.csv", '-Stop', $stopFile) `
  -RedirectStandardOutput "$out\sampler.out" -RedirectStandardError "$out\sampler.err"

# Flags.
$flags = @("--root=$state", '--binder', '--ebpf', '--kernel-release=6.6.0', '--in-sandbox-cgroup=v2', '--net-raw', '--allow-suid', '--network=windows-nat')
if ($Trace -eq 'strace') { $flags += '--debug', "--debug-log=$dbg\debug.log", '--strace', '--strace-log-size=512', "--strace-syscalls=$SC" }
if ($Trace -eq 'debug') { $flags += '--debug', "--debug-log=$dbg\debug.log" }
$flags | Set-Content "$out\runsc-flags.txt"

# Diagnostics for the sandbox process only (create hands its environment to it): an exec client with
# RUNSC_CPUPROFILE would truncate the profile, one with RUNSC_HANG_DUMP would dump.
$env:GVISOR_PROFSTATS = '1'
$env:RUNSC_MEM_DUMP = '1' # memdump -stacks before the kill (the winstub state)
$env:RUNSC_HANG_DUMP = "$dbg\hang.txt:$([Math]::Max(60, $Minutes * 60 - 30))"
if ($Trace -eq 'none') { $env:RUNSC_CPUPROFILE = "$dbg\cpu.pprof" }

try {
$end = ''; $stream = $null
Say 'create'
$t0 = $sw.Elapsed.TotalSeconds
$rc = Invoke-Timed $Runsc ($flags + @('create', '-bundle', $bundle, $id)) 300 "$out\create.out" "$out\create.err"
Remove-Item Env:GVISOR_PROFSTATS, Env:RUNSC_HANG_DUMP, Env:RUNSC_CPUPROFILE -ErrorAction SilentlyContinue
Say "create rc=$rc after $([int]($sw.Elapsed.TotalSeconds - $t0)) s"
if ($rc -eq 0) {
  $r = Rs @('start', $id) 120
  Say "start rc=$($r.Rc) $($r.Out) $($r.Err)"
  Set-Content "$out\start.txt" "rc=$($r.Rc)`n$($r.Out)`n$($r.Err)"
  if ($r.Rc -ne 0) { $end = 'start failed' }
} else { $end = 'create failed' }

if (-not $end) {
  $stream = Start-Bash @((Fwd "$Probe\stream.sh"), $id, (Fwd "$out\stream.txt")) 'stream-sh'
  $mid = $false; $last = 0; $deadline = $t0 + $Minutes * 60
  while ($true) {
    $now = $sw.Elapsed.TotalSeconds
    if ($now -ge $deadline) { $end = "timeout $Minutes min"; break }
    if ((Get-Status) -notin 'running', 'created') { $end = 'container exited'; break }
    $rb = Find-Reboot
    if ($rb) { $end = 'init reboot'; $rb | Set-Content "$out\reboot.txt"; break }
    $r = Rs @('exec', '-env', "PATH=$APATH", $id, '/system/bin/getprop', 'sys.boot_completed') 30
    if ("$($r.Out)".Trim() -eq '1') { $end = 'BOOTED'; break }
    if (-not $mid -and $now - $t0 -ge 120) {
      $mid = $true; Say 'tombstones, mid-run'
      $null = Start-Bash @((Fwd "$Probe\inside.sh"), $id, (Fwd "$out\inside-mid"), 'tombs') 'inside-mid'
    }
    if ($now - $last -ge 60) { $last = $now; Say "waiting: $($r.Rc) '$("$($r.Out)".Trim())' $("$($r.Err)".Trim())" }
    Start-Sleep -Seconds 5
  }
}
$secs = [int]($sw.Elapsed.TotalSeconds - $t0)
"end=$end seconds=$secs" | Tee-Object "$out\state.txt" | Write-Host

# Captures (inside.sh as android-probe runs it), then dmesg.
if ($end -notin 'create failed', 'start failed') {
  if ($end -eq 'BOOTED') { Start-Sleep -Seconds 10 }
  Say 'inside.sh'
  $ib = Start-Bash @((Fwd "$Probe\inside.sh"), $id, (Fwd "$out\inside")) 'inside-sh'
  if (-not $ib.WaitForExit(1500 * 1000)) { $ib.Kill($true); Say 'inside.sh timed out' }
  # bindprop=1: did the single-file read-only bind mount arrive?
  if ($BindProp -eq '1' -and $end -notin 'create failed', 'start failed') {
    $bp = @("create.err: $((Get-Content -Raw "$out\create.err") -replace '\s+', ' ')")
    foreach ($c in @('getprop dalvik.vm.usejit', 'getprop dalvik.vm.usejitprofiles', 'grep usejit /system/build.prop',
        'echo x >> /system/build.prop; echo rc=$?', 'grep -c . /system/build.prop; ls -l /system/build.prop', 'grep -E " /system/build.prop " /proc/self/mountinfo')) {
      $r = Rs @('exec', '-env', "PATH=$APATH", $id, '/system/bin/sh', '-c', $c) 60
      $bp += "## $c (rc=$($r.Rc))", "$($r.Out)".TrimEnd(), "$($r.Err)".TrimEnd()
    }
    $bp | Set-Content "$out\bindprop.txt"
  }
  # Executable views without a file (where %gs sites are left as they are, ADR 0086) and the vDSO, per process.
  $r = Rs @('exec', '-env', "PATH=$APATH", $id, '/system/bin/sh', '-c', 'for m in /proc/[0-9]*/maps; do awk -v p=$m ''$2 ~ /x/ && (NF < 6 || $6 ~ /^\[/) { print p, $0 }'' $m; done 2>/dev/null | head -400') 60
  @("rc=$($r.Rc)", "$($r.Out)".TrimEnd(), "$($r.Err)".TrimEnd()) | Set-Content "$out\exec-anon-maps.txt"
  Say 'dmesg'
  $null = Invoke-Timed $Runsc @("--root=$state", 'exec', '-env', "PATH=$APATH", $id, '/system/bin/sh', '-c', 'dmesg 2>&1 || timeout 5 cat /dev/kmsg 2>&1') 60 "$out\dmesg.txt" "$out\dmesg.err"
}
} catch {
  $end = "harness error: $($_.Exception.Message)"
  Say "$end`n$($_.ScriptStackTrace)"
  "$end`n$($_.ScriptStackTrace)" | Set-Content "$out\harness-error.txt"
  if (-not (Test-Path "$out\state.txt")) { "end=$end seconds=$([int]($sw.Elapsed.TotalSeconds - $t0))" | Set-Content "$out\state.txt" }
}

# Before the kill: the winstub state (DumpState: per live address space its %fs/%gs line) in winstub.stacks.txt, then
# winstub.txt with the PROFSTATS counters of the whole sandbox (%gs sites, left sites by kind, exec scans, TebGS
# writes: exited processes included). The sandbox's raw state.json first: a "running" there with the process
# gone is a sandbox that died; "stopped" with an exit code is init that exited.
Copy-Item "$state\$id\state.json" "$out\sandbox-state.json" -ErrorAction SilentlyContinue
$spid = 0; try { $spid = [int](Get-Content -Raw "$state\$id\state.json" | ConvertFrom-Json).pid } catch {}
if ((Get-Status) -eq 'running') {
  Say 'winstub state'
  foreach ($ma in @(@('memdump', '-stacks', $id, "$out\winstub"), @('memdump', $id, "$out\winstub"))) {
    $m = Rs $ma 180
    Say "$($ma -join ' ') rc=$($m.Rc) $("$($m.Err)".Trim())"
  }
}
# Stop it, keep the sandbox's own logs (std log lines of the platform and GVISOR_PROFSTATS at its exit go to its
# stderr). Copied once the sandbox process is gone: it holds them open for writing (a plain copy then fails).
Say 'kill'
$k = Rs @('kill', $id, 'KILL') 30
for ($i = 0; $i -lt 30 -and (Get-Status) -in 'running', 'created'; $i++) { Start-Sleep -Seconds 2 }
$sp = if ($spid) { Get-Process -Id $spid -ErrorAction SilentlyContinue }
if ($sp) { if (-not $sp.WaitForExit(30000)) { Say "sandbox pid $spid still running after 30 s" } }
if ($spid) { Say "sandbox pid $spid gone: $(-not (Get-Process -Id $spid -ErrorAction SilentlyContinue))" }
function Copy-Shared([string]$src, [string]$dst) {
  try {
    $in = [IO.File]::Open($src, 'Open', 'Read', 'ReadWrite,Delete')
    try { $o = [IO.File]::Create($dst); try { $in.CopyTo($o) } finally { $o.Dispose() } } finally { $in.Dispose() }
  } catch { Say "copy ${src}: $($_.Exception.Message)" }
}
Copy-Shared "$state\$id\stdout.log" "$out\sandbox-stdout.log"
Copy-Shared "$state\$id\stderr.log" "$out\sandbox-stderr.log"
Copy-Item "$state\$id\state.json" "$out\sandbox-state-end.json" -ErrorAction SilentlyContinue
$d = Rs @('delete', '-f', $id) 60
Say "kill rc=$($k.Rc), delete rc=$($d.Rc), $(Get-Status)"
Get-Process runsc -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
if ($stream) { try { $stream.Kill($true) } catch {} }
Set-Content $stopFile ''
if (-not $sampler.WaitForExit(30000)) { $sampler.Kill($true) }
Say 'done'
exit 0
