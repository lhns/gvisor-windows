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

# Probe (probe-m6-boot): where the boot stalls. At each mark: guest per-process CPU (pid ticks state threads
# starttime comm, 100 Hz ticks), the runsc tree's host CPU per process, and the boot timeline from logcat.
$ProcSh = 'cat /proc/[0-9]*/stat 2>/dev/null | awk ''{c=$0; sub(/^[0-9]+ \(/, e, c); i=match(c, /\) [A-Za-z] /); comm=substr(c, 1, i-1); n=split(substr(c, i+2), f); print $1, f[12]+f[13], f[1], f[18], f[20], comm}'' | sort -k2,2nr'
$BootPat = 'boot_progress|Entered the Android system server|SystemServiceManager: Starting phase|BootAnimation|bootanim|am_proc_start|ActivityManager: Start proc|FATAL EXCEPTION|Blocked in|Watchdog|ANR in|has died|Zygote *: |SystemServer: |wm_boot|am_crash|am_anr|sysui_|Exit zygote|onBootPhase|PackageManager: |dex2oat'
$LcSh = "logcat -d -b all -v monotonic > /data/local/tmp/lc.txt 2>&1; L=/data/local/tmp/lc.txt; echo logcat lines `$(wc -l < `$L), first: `$(head -1 `$L | cut -c1-120); grep -E '$BootPat' `$L | grep -v SystemServerTiming | cut -c1-200 > /data/local/tmp/lcb.txt; echo matched `$(wc -l < /data/local/tmp/lcb.txt); head -45 /data/local/tmp/lcb.txt; echo ...; tail -45 /data/local/tmp/lcb.txt; echo -- slowest SystemServerTiming; grep 'took to complete' `$L | awk -F'took to complete: ' '{print `$2+0, `$1}' | sort -nr | head -12 | cut -c1-170; echo -- last SystemServerTiming; grep SystemServerTiming `$L | tail -8 | cut -c1-200"
$Lc2Sh = "L=/data/local/tmp/lc.txt; echo -- top tags; awk '{print `$4, `$5}' `$L | sort | uniq -c | sort -nr | head -15; echo -- F/E tags; awk '`$4 == ""F"" || `$4 == ""E"" {print `$4, `$5}' `$L | sort | uniq -c | sort -nr | head -12; echo -- F lines; awk '`$4 == ""F""' `$L | head -25; echo -- runtime lines; grep -E 'AndroidRuntime|Zygote|zygote|app_process|thread_x86_64|Check failed|art     : |libc    : ' `$L | head -40; echo ...; grep -E 'AndroidRuntime|Zygote|zygote|app_process|thread_x86_64|Check failed' `$L | tail -20; echo -- crash buffer; logcat -d -b crash -v monotonic | head -60; echo -- tombstones; ls -l /data/tombstones /data/anr 2>&1 | head -20; echo -- dmesg; dmesg 2>/dev/null | grep -iE 'zygote|system_server|exited|killed|crash|critical|restart' | tail -40; echo -- libart.so file bytes at 0x208960; xxd -s 0x208960 -l 0x50 /apex/com.android.art/lib64/libart.so"
function Get-TreeCpu {
  $all = @(Get-CimInstance Win32_Process -Property ProcessId, ParentProcessId, Name)
  $ids = [Collections.Generic.HashSet[int]]::new()
  foreach ($r in $all) { if ($r.Name -eq 'runsc.exe') { [void]$ids.Add([int]$r.ProcessId) } }
  do { $n = $ids.Count; foreach ($r in $all) { if ($ids.Contains([int]$r.ParentProcessId)) { [void]$ids.Add([int]$r.ProcessId) } } } while ($ids.Count -ne $n)
  $ps = @(Get-Process -Id @($ids) -ErrorAction SilentlyContinue | ForEach-Object { try { [pscustomobject]@{ P = $_.Id; N = $_.ProcessName; C = $_.TotalProcessorTime.TotalSeconds; U = $_.UserProcessorTime.TotalSeconds; K = $_.PrivilegedProcessorTime.TotalSeconds; T = $_.Threads.Count } } catch {} })
  "host runsc tree: $($ps.Count) processes, cpu $([int]($ps | Measure-Object C -Sum).Sum) s (user $([int]($ps | Measure-Object U -Sum).Sum), kernel $([int]($ps | Measure-Object K -Sum).Sum)); top 8 (pid name cpu user kernel threads):"
  $ps | Sort-Object C -Descending | Select-Object -First 8 | ForEach-Object { '  {0} {1} {2:F1} {3:F1} {4:F1} {5}' -f $_.P, $_.N, $_.C, $_.U, $_.K, $_.T }
}
function Invoke-Mark([string]$name, [switch]$Deep) {
  Say "mark $name"
  $m = [Collections.Generic.List[string]]::new()
  $m.Add("== mark $name at $([int]($sw.Elapsed.TotalSeconds - $t0)) s"); $m.AddRange([string[]]@(Get-TreeCpu))
  $r = Rs @('exec', '-env', "PATH=$APATH", $id, '/system/bin/sh', '-c', $ProcSh) 90
  "$($r.Out)" | Set-Content "$out\procs-$name.txt"
  $m.Add("-- guest processes (rc=$($r.Rc), $(@("$($r.Out)" -split "`n" | Where-Object { $_ }).Count)): pid ticks state threads starttime comm, top 15"); $m.AddRange([string[]]@(("$($r.Out)" -split "`n") | Where-Object { $_ } | Select-Object -First 15))
  # Focus: zygote, system_server (and with -Deep the two hottest): status, fds, threads, debuggerd -b, own logcat.
  $rows = @(("$($r.Out)" -split "`n") | Where-Object { $_ -match '^\d+ ' } | ForEach-Object { $f = $_ -split ' ', 6; [pscustomobject]@{ P = $f[0]; C = $f[5].Trim() } })
  $pids = @($rows | Where-Object { $_.C -match '^(zygote|zygote64|system_server|main|app_process)' } | ForEach-Object P)
  if ($Deep) { $pids += @($rows | Select-Object -First 2 | ForEach-Object P) }
  foreach ($p in @($pids | Select-Object -Unique)) {
    $tsh = "grep -E '^(Name|State|Tgid|PPid|Threads|SigPnd|ShdPnd|SigBlk|SigIgn|SigCgt|voluntary)' /proc/$p/status | tr '\t' ' ' | tr '\n' ';'; echo; echo cmdline: `$(tr '\0' ' ' < /proc/$p/cmdline); echo fds: `$(ls -l /proc/$p/fd 2>/dev/null | awk '{print `$NF}' | sort | uniq -c | sort -nr | head -12 | tr '\n' ';'); cd /proc/$p/task && for t in *; do s=; w=; y=; read -r s < `$t/stat; read -r w < `$t/wchan; read -r y < `$t/syscall; echo `$s\|`$w\|`$y; done 2>/dev/null | awk -F'|' '{c=`$1; sub(/^[0-9]+ \(/, e, c); i=match(c, /\) [A-Za-z] /); comm=substr(c, 1, i-1); n=split(substr(c, i+2), f, / /); split(`$3, y, / /); split(`$1, g, / /); print g[1], f[12]+f[13], f[1], comm, `$2, y[1]}' | sort -k2,2nr | head -20"
    $t = Rs @('exec', '-env', "PATH=$APATH", $id, '/system/bin/sh', '-c', $tsh) 90
    $m.Add("-- process $p (rc=$($t.Rc)): status; cmdline; fds; threads (tid ticks state comm wchan syscall#)"); $m.AddRange([string[]]@(("$($t.Out)" -split "`n") | Where-Object { $_ } | Select-Object -First 24 | ForEach-Object { $_.Substring(0, [Math]::Min(400, $_.Length)) }))
    $d = Rs @('exec', '-env', "PATH=$APATH", $id, '/system/bin/sh', '-c', "timeout 60 debuggerd -b $p 2>&1") 90
    "$($d.Out)`n$($d.Err)" | Set-Content "$out\debuggerd-$name-$p.txt"
    $dl = @(("$($d.Out)" -split "`n") | Where-Object { $_ -and $_ -notmatch '^\s*$' })
    $m.Add("-- debuggerd -b $p (rc=$($d.Rc), $($dl.Count) lines; first 70, frames cut to 160)")
    $m.AddRange([string[]]@($dl | Select-Object -First 70 | ForEach-Object { $_.Substring(0, [Math]::Min(160, $_.Length)) }))
    if ($dl.Count -lt 3) { $m.Add("err: $("$($d.Err)".Trim())") }
    $lp = Rs @('exec', '-env', "PATH=$APATH", $id, '/system/bin/sh', '-c', "logcat -d -b all -v monotonic --pid=$p | tail -40 | cut -c1-220") 60
    $m.Add("-- logcat of pid $p (last 40)"); $m.AddRange([string[]]@(("$($lp.Out)" -split "`n") | Where-Object { $_ }))
  }
  $l = Rs @('exec', '-env', "PATH=$APATH", $id, '/system/bin/sh', '-c', $LcSh) 120
  $m.Add("-- logcat boot timeline (rc=$($l.Rc))"); $m.AddRange([string[]]@(("$($l.Out)" -split "`n") | Where-Object { $_ }))
  if ($name -in '5min', 'end') {
    $x = Rs @('exec', '-env', "PATH=$APATH", $id, '/system/bin/sh', '-c', $Lc2Sh) 120
    $m.Add("-- logcat: tags, F lines, crash buffer, zygote/runtime lines; dmesg init lines (rc=$($x.Rc))"); $m.AddRange([string[]]@(("$($x.Out)" -split "`n") | Where-Object { $_ } | ForEach-Object { $_.Substring(0, [Math]::Min(220, $_.Length)) }))
  }
  $m | Set-Content "$out\mark-$name.txt"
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
if ($BindProp -in '1', '2') {
  # A read-only bind mount of one host file over a file of the erofs root (JIT off through /system/build.prop).
  $o = $cfg | ConvertFrom-Json -Depth 50
  $o.mounts += [pscustomobject]@{ destination = '/system/build.prop'; type = 'bind'; source = "$Work\build.prop.nojit"; options = @('rbind', 'ro') }
  # bindprop=2 (probe): ART's CMC (userfaultfd) GC off through /product/etc/build.prop.
  if ($BindProp -eq '2') { $o.mounts += [pscustomobject]@{ destination = '/product/etc/build.prop'; type = 'bind'; source = "$Work\product.build.prop.nocmc"; options = @('rbind', 'ro') } }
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
  # (probe-m6-boot: no stream.sh: its exec every second, service list and lshal were most of the guest's load)
  $mid = $false; $last = 0; $deadline = $t0 + $Minutes * 60
  $marks = [Collections.Generic.Queue[int]]::new(); foreach ($mk in 5, 10, 15) { if ($mk -lt $Minutes) { $marks.Enqueue($mk) } }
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
    if ($marks.Count -and $now - $t0 -ge $marks.Peek() * 60) {
      $mk = $marks.Dequeue(); try { Invoke-Mark "$($mk)min" -Deep:($mk -ge 10) } catch { Say "mark $mk failed: $($_.Exception.Message)" }
    }
    if ($now - $last -ge 60) { $last = $now; Say "waiting: $($r.Rc) '$("$($r.Out)".Trim())' $("$($r.Err)".Trim())" }
    Start-Sleep -Seconds 5
  }
}
$secs = [int]($sw.Elapsed.TotalSeconds - $t0)
"end=$end seconds=$secs" | Tee-Object "$out\state.txt" | Write-Host

# Captures (inside.sh as android-probe runs it), then dmesg.
if ($end -notin 'create failed', 'start failed') {
  if ((Get-Status) -eq 'running') { try { Invoke-Mark 'end' } catch { Say "mark end failed: $($_.Exception.Message)" } }
  if ($end -eq 'BOOTED') { Start-Sleep -Seconds 10 }
  Say 'inside.sh'
  $ib = Start-Bash @((Fwd "$Probe\inside.sh"), $id, (Fwd "$out\inside")) 'inside-sh'
  if (-not $ib.WaitForExit(1500 * 1000)) { $ib.Kill($true); Say 'inside.sh timed out' }
  # bindprop=1: did the single-file read-only bind mount arrive?
  if ($BindProp -in '1', '2' -and $end -notin 'create failed', 'start failed') {
    $bp = @("create.err: $((Get-Content -Raw "$out\create.err") -replace '\s+', ' ')")
    foreach ($c in @('getprop dalvik.vm.usejit', 'getprop dalvik.vm.usejitprofiles', 'grep usejit /system/build.prop',
        'echo x >> /system/build.prop; echo rc=$?', 'grep -c . /system/build.prop; ls -l /system/build.prop', 'grep -E " /system/build.prop " /proc/self/mountinfo', 'getprop ro.dalvik.vm.enable_uffd_gc; grep -s enable_uffd_gc /system/build.prop /product/etc/build.prop /vendor/build.prop /system_ext/etc/build.prop /odm/etc/build.prop; ls -l /product/etc/build.prop; grep -c . /product/etc/build.prop')) {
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
  # Probe: the hottest %fs/%gs debugger sites (PROFSTATS "winstub hotrip"), resolved against every guest process's
  # executable file mappings, with the file's own bytes around each (24 before, 40 from the site).
  try {
    $hot = @(); if (Test-Path "$out\winstub.txt") { $hot = @(Select-String -Path "$out\winstub.txt" -Pattern '^PROFSTATS key winstub hotrip (\w+) 0x([0-9a-f]+) (.*?) \| ([0-9a-f ]+?)\s+(\d+)\s+[\d.]+ ms' | ForEach-Object {
      $g = $_.Matches[0].Groups; [pscustomobject]@{ Seg = $g[1].Value; Rip = [Convert]::ToUInt64($g[2].Value, 16); Why = $g[3].Value; B = $g[4].Value; N = [long]$g[5].Value } } |
      Sort-Object N -Descending | Select-Object -First 60) }
    $mp = Rs @('exec', '-env', "PATH=$APATH", $id, '/system/bin/sh', '-c', 'grep -H '' r-xp '' /proc/[0-9]*/maps 2>/dev/null') 120
    "$($mp.Out)" | Set-Content "$out\exec-maps.txt"
    $ents = @(("$($mp.Out)" -split "`n") | ForEach-Object { if ($_ -match '^/proc/(\d+)/maps:([0-9a-f]+)-([0-9a-f]+) \S+ ([0-9a-f]+) \S+ \d+\s+(\S.*)$') {
      [pscustomobject]@{ P = $Matches[1]; Lo = [Convert]::ToUInt64($Matches[2], 16); Hi = [Convert]::ToUInt64($Matches[3], 16); Off = [Convert]::ToUInt64($Matches[4], 16); F = $Matches[5].Trim() } } })
    $res = [Collections.Generic.List[string]]::new(); $cmd = [Collections.Generic.List[string]]::new()
    $res.Add("hot %fs/%gs debugger sites (memdump snapshot; $($hot.Count) shown, $($ents.Count) exec mappings): runs seg rip why | insn | file+offset [procs mapping it, distinct files]")
    $k = 0
    foreach ($h in $hot) {
      $in = @($ents | Where-Object { $h.Rip -ge $_.Lo -and $h.Rip -lt $_.Hi })
      $loc = '?'
      if ($in.Count) {
        $e = $in[0]; $fo = $h.Rip - $e.Lo + $e.Off
        $loc = '{0}+{1:x} [{2} procs, {3} files]' -f $e.F, $fo, $in.Count, @($in | ForEach-Object F | Select-Object -Unique).Count
        if ($k -lt 40) { $cmd.Add("echo '#$k $($e.F)+$('{0:x}' -f $fo)'; xxd -p -s $([Math]::Max(0, [long]$fo - 24)) -l 64 '$($e.F)' | tr -d '\n'; echo") }
      }
      $res.Add(('#{0} {1} {2} {3:x} {4} | {5} | {6}' -f $k, $h.N, $h.Seg, $h.Rip, $h.Why, $h.B, $loc)); $k++
    }
    if ($cmd.Count) {
      $xb = Rs @('exec', '-env', "PATH=$APATH", $id, '/system/bin/sh', '-c', ($cmd -join '; ')) 180
      $res.Add("-- file bytes from offset-24, 64 bytes (rc=$($xb.Rc)):"); $res.AddRange([string[]]@(("$($xb.Out)" -split "`n") | Where-Object { $_ }))
    }
    $res | Set-Content "$out\hotsites.txt"
  } catch { Say "hot sites: $($_.Exception.Message)" }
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
