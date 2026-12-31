# Where slow app starts and healthcheck probes spend their time (podman-portable nodes engine-win-clickhouse-slow-start,
# engine-win-dotnet-slow-start, engine-win-healthcheck-probe-cost), as the standard CI user. One engine session per call,
# with GVISOR_PROFSTATS, RUNSC_MEM_DUMP and RUNSC_CPUPROFILE on; a memdump after each step gives the step's counters
# (cumulative, so tools/windows/bench/appstart-table.py takes differences).
#  -Kind clickhouse: clickhouse-server started twice (cold, then with the text cache warm), each time to its first answer
#    to SELECT 1 over HTTP; memdumps every 20 s of the cold start and two -stacks dumps; then the server's threads, maps
#    and log, `podman exec clickhouse-client` timed (what the podman-portable workload polls with), `clickhouse local` twice.
#  -Kind dotnet: the ASP.NET sample started -N times to its first HTTP 200 (the first cold), then once with W^X off.
#  -Kind health: an alpine container with a healthcheck and no timer. -N each of podman version, inspect, exec true and
#    healthcheck run through the API; then in the engine (runsc exec, timed in the guest with $EPOCHREALTIME) the probe
#    of podman-portable's healthcheck loop (podman inspect + podman healthcheck run) and its parts, with the events.
#  -Kind busystart: -N rounds of a container B started (`podman run -d`) and `podman run --rm` and `podman exec` timed, first with no
#    other container, then while container A runs 8 busy processes with no CPU flags. Gate (windows-profile.yml): the median busy
#    start_b must be <= max(2 x idle median, 1 s), no timeout (gw:platform-busy-guest-engine-share, pp:engine-win-busy-container-starves-engine).
#  -Kind busyfair: what stub demotion (WINSTUB_DEMOTE_MS) could break: two busy containers' CPU split, pgbench next to a busy container,
#    a guest lock held by a starved thread (tools/windows/bench/lockhold). Rows fair_*, pg_*, lock_*; no gate.
#  -Kind healthtrace: the in-guest probe 3 times under runsc --strace (execve, exit_group, wait4, syncs), debug logs on.
# Readiness is polled from a sidecar alpine container in the app's network namespace (the harness publishes no ports);
# it prints its date when the app first answers. Times: run_to_up = from the host's `podman run -d` to that answer,
# start_to_up = from the container's StartedAt.
# Lines "APPSTART <label> <name> <values>" go to -Out\appstart-<label>.txt; memdumps to -Out\as-<label>-<nn>-<step>.txt.
param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][ValidateSet('native', 'rewrite', 'rewrite-fxsave')][string]$Mode,
  [Parameter(Mandatory)][ValidateSet('clickhouse', 'dotnet', 'health', 'healthtrace', 'busystart', 'busyfair')][string]$Kind, [Parameter(Mandatory)][string]$Out,
  [string]$Label = '', [string]$Extra = '', [int]$N = 3, [string]$RunscExe = '')
$ErrorActionPreference = 'Continue'
. "$PSScriptRoot\lib.ps1"   # Find-Podman, Engine-Url, Set-Leg
if (-not $Label) { $Label = "$Kind-$Mode" }
$repo = (Resolve-Path "$PSScriptRoot\..\..\..").Path
$runsc = if ($RunscExe.TrimStart('+')) { $RunscExe.TrimStart('+') } else { "$Root\bin\runsc.exe" }   # (+path: another commit's runsc.exe)
$podman = Find-Podman $Root
$work = "$Root\std\as-$Label"   # (each session runs as a new standard user, who cannot open an earlier one's store)
New-Item -ItemType Directory -Force $Out | Out-Null
Remove-Item "$work\logs" -Recurse -Force -ErrorAction SilentlyContinue
$res = "$Out\appstart-$Label.txt"
$inv = [cultureinfo]::InvariantCulture
function Emit([string]$name, $v) { "APPSTART $Label $name $v" | Tee-Object -Append $res }
function F($x) { ([double]$x).ToString('F3', $inv) }
function Now { [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0 }
Set-Leg $Mode
$env:RUNSC_MEM_DUMP = '1'
if ($Kind -notin 'busystart', 'busyfair') { $env:GVISOR_PROFSTATS = '1'; $env:RUNSC_CPUPROFILE = "$Out\cpu-$Label.pprof" }   # (busystart: the product-like engine)
$env:RUNSC_EXTRA_FLAGS = ''
foreach ($kv in ($Extra -split '\+' | Where-Object { $_ })) { $k, $v = $kv -split '=', 2; Set-Item "Env:$k" $v; Write-Host "env $k=$v" }
# APPSTART_DISKCACHE=1: the patched-text cache on disk (ADR 0067), in this user's local cache folder (outside every mount).
if ($env:APPSTART_DISKCACHE -eq '1') { $env:WINSTUB_TEXTCACHE_DIR = "$env:LOCALAPPDATA\gvisor-windows\patchcache\$Label"; Write-Host "disk cache $env:WINSTUB_TEXTCACHE_DIR" }
$quiet = $true
# APPSTART_STRACE=a/b: runsc --strace of syscalls a and b (debug logs on); APPSTART_TIMEOUT: the wait for an answer (s).
if ($env:APPSTART_STRACE) { $env:RUNSC_EXTRA_FLAGS = '--strace --strace-syscalls=' + ($env:APPSTART_STRACE -replace '/', ','); $quiet = $false }
# APPSTART_CTR_ENV=K=V/K=V: environment of the app's container (ClickHouse, .NET).
$ctrEnv = @(($env:APPSTART_CTR_ENV -split '/' | Where-Object { $_ }) | ForEach-Object { '-e', $_ })
$timeout = if ($env:APPSTART_TIMEOUT) { [int]$env:APPSTART_TIMEOUT } else { 600 }
if ($Kind -eq 'healthtrace') { $env:RUNSC_EXTRA_FLAGS = '--strace --strace-syscalls=execve,execveat,exit_group,wait4,fsync,fdatasync'; $quiet = $false }

$alpine = 'mirror.gcr.io/library/alpine:3.20'
$ch = 'docker.io/clickhouse/clickhouse-server:24.8.14.39@sha256:1ffa82edee000a42c09313bd9f1293d94c570aee74babc1b3ca9983a35fa597b'
$dn = 'mcr.microsoft.com/dotnet/samples:aspnetapp@sha256:2b829a1c64032e17d0fd4ba55d18d0553b7a1e0d0b740f1aa2df8d3021008db6'

$sw = [Diagnostics.Stopwatch]::StartNew()
try { & "$repo\tools\windows\podman\start-engine.ps1" -Runsc $runsc -Work $work -Name ci -Image "$Root\podman.erofs" -Podman $podman -Quiet:$quiet } catch { Write-Host "engine start failed: $_"; exit 1 }
Emit 'engine_start_s' (F $sw.Elapsed.TotalSeconds)
$url = Engine-Url $work
function P { & $podman --url $script:url @args }
# A first `podman run` of a small container, timed (what the engine patches for any run).
function Time-Run([string]$name) { $s = Now; P run --rm $alpine true 2>&1 | Out-Null; Emit $name $(if ($LASTEXITCODE -eq 0) { F ((Now) - $s) } else { "fail(rc $LASTEXITCODE)" }) }
# APPSTART_RESTART=n: n times the engine stopped and started again in the session (the memory text cache gone; with
# APPSTART_DISKCACHE=1 the cache on disk kept, ADR 0067), its start and a first run timed.
function Restart-Engine([string]$r = 'restart') {
  & "$repo\tools\windows\podman\start-engine.ps1" -Action stop -Runsc $runsc -Work $work -Name ci | Out-Null
  $sw = [Diagnostics.Stopwatch]::StartNew()
  try { & "$repo\tools\windows\podman\start-engine.ps1" -Runsc $runsc -Work $work -Name ci -Image "$Root\podman.erofs" -Podman $podman -Quiet:$quiet } catch { Write-Host "engine restart failed: $_"; exit 1 }
  Emit "engine_${r}_s" (F $sw.Elapsed.TotalSeconds)
  $script:url = Engine-Url $work
  Dump "${r}ed"
  Time-Run "${r}_run_alpine_s"; Dump "$r-run"
}

# Sentry and stub CPU, every 2 s: runsc.exe and the winstub-*.exe processes alive at that moment (user and kernel seconds).
$cpuFile = "$Out\appstart-$Label.cpu"
$sampler = Start-ThreadJob -ArgumentList $cpuFile -ScriptBlock {
  param($f)
  while ($true) {
    $r = Get-Process runsc -ErrorAction SilentlyContinue; $s = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'winstub-*' })
    $ru = ($r | Measure-Object -Sum { $_.UserProcessorTime.TotalSeconds }).Sum; $rk = ($r | Measure-Object -Sum { $_.PrivilegedProcessorTime.TotalSeconds }).Sum
    $su = ($s | Measure-Object -Sum { $_.UserProcessorTime.TotalSeconds }).Sum; $sk = ($s | Measure-Object -Sum { $_.PrivilegedProcessorTime.TotalSeconds }).Sum
    $th = ($s | Measure-Object -Sum { $_.Threads.Count }).Sum
    "CPU {0:F1} runsc_user {1:F2} runsc_kernel {2:F2} stubs {3} stub_threads {4} stubs_user {5:F2} stubs_kernel {6:F2}" -f ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0), $ru, $rk, $s.Count, $th, $su, $sk | Add-Content $f
    Start-Sleep -Seconds 2
  }
}

$dumpN = 0
function Dump([string]$step) {
  $script:dumpN++
  "MARK $(F (Now)) $('{0:D2}' -f $script:dumpN) $step" | Add-Content "$Out\as-$Label.marks"
  & $runsc memdump podman-ci ("$Out\as-$Label-{0:D2}-$step" -f $script:dumpN) 2>&1 | ForEach-Object { Write-Host "memdump: $_" }
}
# Top-Events <step>: the 15 most counted 'winstub event' lines of the dump just taken (memdump prints PROFSTATS key <name> <count> <ms> ms).
function Top-Events([string]$step) {
  $pre = "as-$Label-{0:D2}-$step" -f $script:dumpN
  $rows = foreach ($df in @(Get-ChildItem $Out -File -Filter "$pre*" -ErrorAction SilentlyContinue)) {
    foreach ($l in (Select-String -Path $df.FullName -Pattern 'winstub event' -ErrorAction SilentlyContinue)) {
      if ($l.Line -match '^(.*?)\s+(\d+)\s+[\d.]+ ms\s*$') { [pscustomobject]@{ n = [int64]$Matches[2]; l = $l.Line.Trim() } }
    }
  }
  Write-Host "top winstub events [$step]:"
  @($rows | Sort-Object n -Descending | Select-Object -First 15) | ForEach-Object { Write-Host "  $($_.l)" }
}
function Pull([string]$img) {
  $t = Now; P pull -q $img 2>&1 | Out-Null; $rc = $LASTEXITCODE
  Emit "pull_s" "$(F ((Now) - $t)) rc=$rc $img"
  return $rc -eq 0
}

# Start-App <step> <poll url> <run args...>: runs the app detached, a sidecar polling <poll url> in its network namespace,
# waits for the sidecar's UP (at most 600 s), memdumps (-Series: every 20 s, -stacks at 30 and 90 s), emits the times.
function Start-App([string]$step, [string]$poll, [string[]]$runArgs, [switch]$Series, [string]$Every = '0.2') {
  P rm -f app poll 2>&1 | Out-Null
  $t0 = Now
  $ro = P run -d --name app --log-driver k8s-file @runArgs 2>&1 | Out-String
  if ($LASTEXITCODE -ne 0) { Emit "${step}_run_to_up_s" "fail(run: $($ro.Trim() -replace '\s+', ' '))"; return }
  $sh = 'until wget -q -T 2 -O /dev/null ''{URL}''; do sleep {EVERY}; done; echo UP'.Replace('{URL}', $poll).Replace('{EVERY}', $Every)
  P run -d --name poll --log-driver k8s-file --network container:app $alpine sh -c $sh 2>&1 | Out-Null
  $w = Start-Process -FilePath $podman -ArgumentList '--url', $url, 'wait', 'poll' -PassThru -NoNewWindow -RedirectStandardOutput "$Out\wait-$Label-$step.txt"
  $next = 20; $stk = @(30, 90, 300); $tick = 0; $tUp = $null
  while (-not $w.WaitForExit(250)) {
    $el = (Now) - $t0
    if ($el -gt $timeout) { break }
    if ((++$tick % 40) -eq 0 -and (P inspect app --format '{{.State.Running}}' 2>&1 | Out-String).Trim() -ne 'true') { Write-Host "${step}: the app stopped"; break }
    if ($Series -and $el -ge $next) { Dump "$step-t$next"; $next += 20 }
    if ($Series -and $stk.Count -gt 0 -and $el -ge $stk[0]) { & $runsc memdump -stacks podman-ci "$Out\as-$Label-$step-t$($stk[0])" 2>&1 | Out-Null; $stk = @($stk | Select-Object -Skip 1) }
  }
  if ($w.HasExited) { $tUp = Now }   # (the sidecar exits at the first answer; busybox date has no %N, so the host times it)
  $log = (P logs poll 2>&1 | Out-String)
  $up = if ($tUp -and $log -match '(?m)^UP') { $tUp } else { $null }
  $sa = (P inspect app --format '{{.State.StartedAt.UnixNano}}' 2>&1 | Out-String).Trim()
  if ($null -eq $up) { Emit "${step}_run_to_up_s" "fail(no answer in $(F ((Now) - $t0)) s; poll [$($log.Trim() -replace '\s+', ' ')])" }
  else {
    Emit "${step}_run_to_up_s" (F ($up - $t0))
    if ($sa -match '^\d+$') { Emit "${step}_start_to_up_s" (F ($up - [double]$sa / 1e9)) }
  }
  if ($Series) { Guest-Ps $step }
  # APPSTART_STACKS=1: the goroutines and the winstub state (events, replies, waits per thread) right after the answer.
  if ($env:APPSTART_STACKS -eq '1') { & $runsc memdump -stacks podman-ci "$Out\as-$Label-$step-up" 2>&1 | Out-Null }
  P logs app 2>&1 | Set-Content "$Out\appstart-$Label-$step-app.log"
  Emit "${step}_app_state" ((P inspect app --format '{{.State.Status}} exit={{.State.ExitCode}}' 2>&1 | Out-String).Trim() -replace '\s+', ' ')
  Dump $step
}
# Guest-Ps <step>: the app's processes and threads (name and state), by exec in the app (a sidecar cannot join its pid
# namespace: the engine creates no cgroups).
function Guest-Ps([string]$step) {
  $ps = 'for p in /proc/[0-9]*; do echo "== ${p#/proc/} $(tr "\0" " " < $p/cmdline | cut -c1-120)"; for t in $p/task/*; do set -- $(cat $t/stat 2>/dev/null); echo "  $(cat $t/comm) $3 utime=${14} stime=${15}"; done; done'
  $b = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($ps))
  P exec -e "S=$b" app sh -c 'printf %s $S | base64 -d | sh' 2>&1 | Set-Content "$Out\appstart-$Label-$step-ps.txt"
}
function Stop-App { P rm -f -t 5 poll app 2>&1 | Out-Null }

switch ($Kind) {
  'clickhouse' {
    if (-not (Pull $ch)) { break }
    Pull $alpine | Out-Null
    Time-Run 'run_alpine_s'
    P run --rm --log-driver k8s-file --entrypoint sh $ch -c 'ls -lL /usr/bin/clickhouse*; nproc' 2>&1 | Set-Content "$Out\appstart-$Label-binary.txt"
    Dump 'pulled'
    # CH_NOPTRACE=1: ptrace refused by a seccomp profile. The server hashes its loaded code, which holds the patched syscall
    # sites, and exits with code 246 on a mismatch unless ptrace(PTRACE_TRACEME) fails (it then takes the change for a
    # debugger's breakpoints); skip_binary_checksum_checks does not stop it in 24.8 (run 49706370808).
    $chArgs = @('--ulimit', 'nofile=262144:262144', '-v', 'chlog:/var/log/clickhouse-server') + $ctrEnv
    if ($env:CH_NOPTRACE -eq '1') {
      # (the engine opens the profile: it goes into the store folder, /var/lib/containers in the engine)
      '{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["ptrace"],"action":"SCMP_ACT_ERRNO","errnoRet":1}]}' | Set-Content -Encoding ascii "$work\storage\noptrace.json"
      $chArgs += @('--security-opt', 'seccomp=/var/lib/containers/noptrace.json')
    }
    $chArgs += @($ch)
    Start-App 'cold' 'http://127.0.0.1:8123/?query=SELECT%201' $chArgs -Series -Every 1
    $info = 'nproc; echo threads $(ls /proc/1/task | wc -l); echo maps $(wc -l < /proc/1/maps); ls -l /usr/bin/clickhouse; grep -E ''^(VmSize|VmRSS|Threads)'' /proc/1/status; ps -eo pid,nlwp,time,args'
    P exec app sh -c $info 2>&1 | Tee-Object "$Out\appstart-$Label-cold-proc.txt" | Out-Null
    $t = @(); for ($i = 0; $i -lt 3; $i++) { $s = Now; P exec app clickhouse-client -q 'SELECT 1' 2>&1 | Out-Null; $t += if ($LASTEXITCODE -eq 0) { F ((Now) - $s) } else { 'fail' } }
    Emit 'exec_client_s' ($t -join ' ')
    Dump 'exec-client'
    P run --rm --log-driver k8s-file -v chlog:/l $alpine sh -c 'tail -n 3000 /l/clickhouse-server.log; echo ===== err; tail -n 200 /l/clickhouse-server.err.log' 2>&1 | Set-Content "$Out\appstart-$Label-cold-server.log"
    Stop-App; Dump 'stopped'
    # APPSTART_MIX_DOTNET=n: n starts of the .NET sample between ClickHouse's cold and warm starts, one engine (ADR 0066's
    # mixed case: .NET's never-reused entries must not grow the cache, nor wipe ClickHouse's after its growth).
    if ($env:APPSTART_MIX_DOTNET -and (Pull $dn)) {
      for ($i = 1; $i -le [int]$env:APPSTART_MIX_DOTNET; $i++) { Start-App "dn$i" 'http://127.0.0.1:8080/' @($dn); Stop-App; Dump "dn-stopped$i" }
    }
    Start-App 'warm' 'http://127.0.0.1:8123/?query=SELECT%201' $chArgs -Every 1
    P run --rm --log-driver k8s-file -v chlog:/l $alpine sh -c 'tail -n 3000 /l/clickhouse-server.log' 2>&1 | Set-Content "$Out\appstart-$Label-warm-server.log"
    Stop-App; Dump 'stopped2'
    # APPSTART_RESTART=n: the engine restarted (memory cache gone, disk cache kept, ADR 0067), then the server again; n times.
    for ($i = 1; $i -le [int]$env:APPSTART_RESTART; $i++) {
      $r = if ($i -eq 1) { 'restart' } else { "restart$i" }
      Restart-Engine $r
      Start-App "$r-cold" 'http://127.0.0.1:8123/?query=SELECT%201' $chArgs -Every 1
      Stop-App; Dump "$r-stopped"
    }
    # APPSTART_IDLE_S=n (with WINSTUB_TEXTCACHE_IDLE_S below n): the text cache's idle shrink (ADR 0066) shows in the dumps
    # before and after the wait (bound back to the start value), and the next run patches the binary again.
    if ($env:APPSTART_IDLE_S) {
      Start-Sleep -Seconds ([int]$env:APPSTART_IDLE_S); Dump 'idle-waited'
      $s = Now; P run --rm --entrypoint clickhouse $ch local --query 'SELECT 1' 2>&1 | Out-Null
      Emit 'local_after_idle_s' $(if ($LASTEXITCODE -eq 0) { F ((Now) - $s) } else { "fail(rc $LASTEXITCODE)" }); Dump 'local-after-idle'
    }
    for ($i = 1; $i -le 2; $i++) {
      $s = Now; P run --rm --entrypoint clickhouse $ch local --query 'SELECT 1' 2>&1 | Out-Null
      Emit "local${i}_s" $(if ($LASTEXITCODE -eq 0) { F ((Now) - $s) } else { "fail(rc $LASTEXITCODE)" })
      Dump "local$i"
    }
  }
  'dotnet' {
    if (-not (Pull $dn)) { break }
    Pull $alpine | Out-Null
    Dump 'pulled'
    Time-Run 'run_alpine_s'
    for ($i = 1; $i -le $N; $i++) { Start-App "start$i" 'http://127.0.0.1:8080/' ($ctrEnv + @($dn)); Stop-App; Dump "stopped$i" }
    for ($i = 1; $i -le [int]$env:APPSTART_RESTART; $i++) {
      $r = if ($i -eq 1) { 'restart' } else { "restart$i" }
      Restart-Engine $r; Start-App "$r-start" 'http://127.0.0.1:8080/' ($ctrEnv + @($dn)); Stop-App; Dump "$r-stopped"
    }
    Start-App 'wxoff' 'http://127.0.0.1:8080/' @('-e', 'DOTNET_EnableWriteXorExecute=0', $dn); Stop-App; Dump 'stopped-wxoff'
    P run --rm --entrypoint dotnet $dn --info 2>&1 | Out-Null; Dump 'info'
  }
  'busystart' {
    if (-not (Pull $alpine)) { break }
    P run --rm $alpine true 2>&1 | Out-Null   # (warm-up: the first run patches the binaries)
    # Scheduling facts, as info lines (priority classes of the session, runsc and the stubs; the foreground boost; the system's quantum setting).
    function PrioOf($ps) { $g = @($ps | ForEach-Object { try { "$($_.PriorityClass)" } catch { 'unreadable' } } | Group-Object | Sort-Object Name | ForEach-Object { "$($_.Name):$($_.Count)" }); if ($g) { $g -join ',' } else { 'none' } }
    $cpuName = try { (Get-ItemPropertyValue 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0' ProcessorNameString).Trim() } catch { 'unknown' }
    Emit 'cpu' "$cpuName ($([Environment]::ProcessorCount) logical)"
    Emit 'win32_priority_separation' $(try { '0x{0:X}' -f (Get-ItemPropertyValue 'HKLM:\SYSTEM\CurrentControlSet\Control\PriorityControl' Win32PrioritySeparation) } catch { "unreadable($_)" })
    Emit 'prio_session' (PrioOf (Get-Process -Id $PID))
    function PrioProbe([string]$tag) {
      Emit "prio_runsc$tag" (PrioOf (Get-Process runsc -ErrorAction SilentlyContinue))
      Emit "prio_boost_runsc$tag" (@(Get-Process runsc -ErrorAction SilentlyContinue | ForEach-Object { try { "$($_.PriorityBoostEnabled)" } catch { 'unreadable' } }) -join ',')
      Emit "prio_stubs$tag" (PrioOf @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'winstub-*' }))
    }
    PrioProbe '_idle'
    $spin = 'for i in 1 2 3 4 5 6 7 8; do (while :; do :; done) & done; wait'
    # Each podman call has a time limit (BUSYSTART_TIMEOUT s, default 120): a call over it is killed, emitted as timeout,
    # and the engine is probed with `podman info` (60 s limit) before the phase moves on.
    $lim = if ($env:BUSYSTART_TIMEOUT) { [int]$env:BUSYSTART_TIMEOUT } else { 120 }
    function TP([int]$secs, [string[]]$a) {
      $psi = [Diagnostics.ProcessStartInfo]::new($podman); foreach ($x in @('--url', $script:url) + $a) { $psi.ArgumentList.Add($x) }
      $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.UseShellExecute = $false
      $s = Now; $pr = [Diagnostics.Process]::Start($psi); $null = $pr.StandardOutput.ReadToEndAsync(); $null = $pr.StandardError.ReadToEndAsync()
      if (-not $pr.WaitForExit($secs * 1000)) { try { $pr.Kill($true) } catch {}; return 'timeout' }
      if ($pr.ExitCode -eq 0) { F ((Now) - $s) } else { "fail(rc $($pr.ExitCode))" }
    }
    # BUSYSTART_ARMS=a/b/c (default base) and BUSYSTART_N (busy rounds, default -N): diagnosis arms, one busy round each per round
    # (arms: base plain; acpus/acpusm1 A with --cpus n / n-1; ashares A --cpu-shares 1024; bshares B --cpu-shares 1024;
    # runscup runsc one priority class up; adown A's hot stubs one class down; aaff A's hot stubs off CPU 0). Non-base arms emit
    # <arm>_busy_* rows; busysample.ps1 samples the threads of runsc, A's hot stubs and the other stubs during each busy round.
    $arms = @($(if ($env:BUSYSTART_ARMS) { $env:BUSYSTART_ARMS } else { 'base' }) -split '/' | Where-Object { $_ })
    $nb = if ($env:BUSYSTART_N) { [int]$env:BUSYSTART_N } else { $N }
    $ncpu = [Environment]::ProcessorCount
    $pwshExe = (Get-Process -Id $PID).Path
    $stepUp = @{ Idle = 'BelowNormal'; BelowNormal = 'Normal'; Normal = 'AboveNormal'; AboveNormal = 'High' }
    $stepDown = @{ Normal = 'BelowNormal'; AboveNormal = 'Normal'; BelowNormal = 'Idle'; High = 'AboveNormal' }
    # The winstub processes using more than 0.3 s CPU in one second (A's busy loops).
    function Get-HotStubs {
      $a = @{}; foreach ($p in @(Get-Process -Name 'winstub-*' -ErrorAction SilentlyContinue)) { try { $a[$p.Id] = $p.TotalProcessorTime.TotalSeconds } catch {} }
      Start-Sleep 1
      @($a.Keys | Where-Object { try { (Get-Process -Id $_ -ErrorAction Stop).TotalProcessorTime.TotalSeconds - $a[$_] -gt 0.3 } catch { $false } })
    }
    # Applies $f to each process id; returns 'ok' or the first error with the count that worked (the stubs run in an AppContainer: opening may fail).
    function Apply-Procs($ids, [scriptblock]$f) {
      $ok = 0; $err = $null
      foreach ($id in $ids) { try { & $f (Get-Process -Id $id -ErrorAction Stop); $ok++ } catch { if (-not $err) { $err = "$($_.Exception.Message)" -replace '\s+', ' ' } } }
      if (-not @($ids).Count) { 'err(no processes)' } elseif ($err) { "err($ok/$(@($ids).Count) ok: $err)" } else { 'ok' }
    }
    function Start-Dumps([string]$flag) {
      Start-ThreadJob -ArgumentList $runsc, $Out, $Label, $flag -ScriptBlock {
        param($rs, $o, $l, $flag)
        $t0 = [Diagnostics.Stopwatch]::StartNew()
        foreach ($at in 5, 12) {
          while ($t0.Elapsed.TotalSeconds -lt $at -and -not (Test-Path $flag)) { Start-Sleep -Milliseconds 200 }
          if (Test-Path $flag) { return }   # (start_b is done: nothing to catch)
          $p = Start-Process $rs -ArgumentList 'memdump', '-stacks', 'podman-ci', "$o\as-$l-stall-${at}s" -PassThru -WindowStyle Hidden
          if (-not $p.WaitForExit(60000)) { try { $p.Kill() } catch {} }
        }
      }
    }
    $probed = $false
    for ($i = 1; $i -le $N; $i++) {   # idle: B plain
      TP 60 @('rm', '-f', '-t', '0', 'busya', 'busyb') | Out-Null
      $t = [ordered]@{}
      $t['start_b'] = TP $lim @('run', '-d', '--name', 'busyb', $alpine, 'sleep', '600')
      if ($t['start_b'] -ne 'timeout') { $t['run_rm'] = TP $lim @('run', '--rm', $alpine, 'true') }
      if ($t['start_b'] -ne 'timeout' -and $t['run_rm'] -ne 'timeout') { $t['exec'] = TP $lim @('exec', 'busyb', 'true') }
      foreach ($k in $t.Keys) { Emit "idle_${k}_s_$i" $t[$k] }
      if ($t.Values -contains 'timeout') { Emit "idle_info_after_timeout_s_$i" (TP 60 @('info')); TP 120 @('rm', '-f', '-t', '0', 'busya', 'busyb') | Out-Null; break }
      TP 120 @('rm', '-f', '-t', '0', 'busya', 'busyb') | Out-Null
    }
    if ($env:GVISOR_PROFSTATS -eq '1') { Dump 'idle'; Top-Events 'idle' }   # (K=V extras are applied above, after the kind's defaults)
    for ($i = 1; $i -le $nb; $i++) {
      foreach ($arm in $arms) {
        $pre = if ($arm -eq 'base') { '' } else { "${arm}_" }
        TP 60 @('rm', '-f', '-t', '0', 'busya', 'busyb') | Out-Null
        $aFlags = switch ($arm) { 'acpus' { @('--cpus', "$ncpu") } 'acpusm1' { @('--cpus', "$($ncpu - 1)") } 'ashares' { @('--cpu-shares', '1024') } default { @() } }
        $bFlags = if ($arm -eq 'bshares') { @('--cpu-shares', '1024') } else { @() }
        $a = TP $lim (@('run', '-d', '--name', 'busya') + $aFlags + @($alpine, 'sh', '-c', $spin))
        Emit "${pre}busy_start_a_s_$i" $a
        if ($a -eq 'timeout') { Emit "${pre}busy_info_after_timeout_s_$i" (TP 60 @('info')); TP 120 @('rm', '-f', '-t', '0', 'busya', 'busyb') | Out-Null; continue }
        Start-Sleep 6
        if (-not $probed) { PrioProbe ''; $probed = $true }
        $hot = @(Get-HotStubs)
        Emit "${arm}_hot_stubs_$i" $hot.Count
        $undo = $null
        switch ($arm) {
          'runscup' {
            $old = @{}
            $r = Apply-Procs @((Get-Process runsc -ErrorAction SilentlyContinue).Id) { param($p) $c = "$($p.PriorityClass)"; $old[$p.Id] = $c; if ($stepUp[$c]) { $p.PriorityClass = $stepUp[$c] } }
            $undo = { foreach ($id in $old.Keys) { try { (Get-Process -Id $id -ErrorAction Stop).PriorityClass = $old[$id] } catch {} } }
            Emit "${arm}_action_$i" $r
          }
          'adown' { Emit "${arm}_action_$i" (Apply-Procs $hot { param($p) $c = "$($p.PriorityClass)"; if ($stepDown[$c]) { $p.PriorityClass = $stepDown[$c] } }) }
          'aaff' { $mask = ([int64]1 -shl [math]::Min($ncpu, 62)) - 1 -bxor 1; Emit "${arm}_action_$i" (Apply-Procs $hot { param($p) $p.ProcessorAffinity = [IntPtr]$mask }) }
        }
        $tag = "$arm-$i"; $stop = "$Out\busysample-$tag.stop"; Remove-Item $stop -ErrorAction SilentlyContinue
        $hp = if ($hot.Count) { $hot -join ',' } else { 'none' }
        $sp = $null
        try {
          $sp = Start-Process $pwshExe -ArgumentList '-NoProfile', '-File', "$PSScriptRoot\busysample.ps1", '-Out', $Out, '-Tag', $tag, '-ResFile', $res, '-HotPids', $hp, '-StopFile', $stop, '-MaxSeconds', '150' -PassThru -WindowStyle Hidden
          $sp.PriorityClass = 'High'
        } catch { Write-Host "sampler: $_" }   # (so it is not starved; this script stays Normal for podman's children)
        $flag = "$Out\busystartb-$tag.done"; Remove-Item $flag -ErrorAction SilentlyContinue
        $dj = if ($arm -eq 'base' -and $i -eq 1) { Start-Dumps $flag }
        $t = [ordered]@{}
        $t['start_b'] = TP $lim (@('run', '-d', '--name', 'busyb') + $bFlags + @($alpine, 'sleep', '600'))
        'done' | Set-Content $flag
        if ($t['start_b'] -ne 'timeout') { $t['run_rm'] = TP $lim @('run', '--rm', $alpine, 'true') }
        if ($t['start_b'] -ne 'timeout' -and $t['run_rm'] -ne 'timeout') { $t['exec'] = TP $lim @('exec', 'busyb', 'true') }
        'stop' | Set-Content $stop
        if ($sp -and -not $sp.WaitForExit(20000)) { try { $sp.Kill() } catch {} }
        if ($dj) { $null = Wait-Job $dj -Timeout 70; Remove-Job $dj -Force -ErrorAction SilentlyContinue }
        if (Test-Path $res) { Get-Content $res | Where-Object { $_ -like "SAMPLE $tag *" } | ForEach-Object { Write-Host $_ } }
        if ($undo) { & $undo }
        foreach ($k in $t.Keys) { Emit "${pre}busy_${k}_s_$i" $t[$k] }
        if ($t.Values -contains 'timeout') { Emit "${pre}busy_info_after_timeout_s_$i" (TP 60 @('info')) }
        TP 120 @('rm', '-f', '-t', '0', 'busya', 'busyb') | Out-Null
      }
    }
    if ($env:GVISOR_PROFSTATS -eq '1') { Dump 'busy'; Top-Events 'busy' }
    Dump 'busystart'
  }
  'busyfair' {
    # What the engine's demotion of a long-running stub (WINSTUB_DEMOTE_MS) could break: 1. two busy containers must still share
    # the CPU about evenly; 2. pgbench next to a busy container; 3. a guest lock held by a thread that a busy neighbour starves
    # (tools/windows/bench/lockhold). Rows: fair_*, pg_*, lock_*, fair_done. Host CPU of a set of stubs = sum of
    # TotalProcessorTime over the window (a pid that vanishes counts up to its last read).
    if (-not (Pull $alpine)) { break }
    P run --rm $alpine true 2>&1 | Out-Null   # (warm-up: the first run patches the binaries)
    $spin = 'for i in 1 2 3 4 5 6 7 8; do (while :; do :; done) & done; wait'
    $lim = if ($env:BUSYSTART_TIMEOUT) { [int]$env:BUSYSTART_TIMEOUT } else { 120 }
    $pgImg = 'docker.io/library/postgres:16'   # (the apps benches' image)
    # A podman call as a process: PStart, then PWait (limit in s; $tick runs about every second while it runs).
    # PWait returns rc (or 'timeout'), the stdout and stderr text and the seconds.
    function PStart([string[]]$a) {
      $psi = [Diagnostics.ProcessStartInfo]::new($podman); foreach ($x in @('--url', $script:url) + $a) { $psi.ArgumentList.Add($x) }
      $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.UseShellExecute = $false
      $s = Now; $pr = [Diagnostics.Process]::Start($psi)
      @{ pr = $pr; so = $pr.StandardOutput.ReadToEndAsync(); se = $pr.StandardError.ReadToEndAsync(); s = $s }
    }
    function PWait($h, [int]$secs, [scriptblock]$tick) {
      $end = (Now) + $secs
      while (-not $h.pr.WaitForExit(1000)) {
        if ($tick) { & $tick }
        if ((Now) -gt $end) { try { $h.pr.Kill($true) } catch {}; return @{ rc = 'timeout'; out = ''; secs = (Now) - $h.s } }
      }
      if ($tick) { & $tick }
      $h.pr.WaitForExit()
      @{ rc = $h.pr.ExitCode; out = ($h.so.Result + "`n" + $h.se.Result); secs = (Now) - $h.s }
    }
    function TPO([int]$secs, [string[]]$a, [scriptblock]$tick) { PWait (PStart $a) $secs $tick }
    function RmAll { TPO 120 @('rm', '-f', '-t', '0', 'fa1', 'fa2', 'fpg', 'fbusy', 'lh') | Out-Null }
    function StubPids { @(Get-Process -Name 'winstub-*' -ErrorAction SilentlyContinue | ForEach-Object { $_.Id }) }
    # CPU of a pid set over a window: Watch reads the first values, Tick the later ones (the last read of a vanished pid stays), Cpu the sum.
    # Watch with $pat (a process name pattern) takes every process of that name, also ones that start later (counted from 0).
    function Watch($pids, [string]$pat) {
      if ($pat) { $pids = @(Get-Process -Name $pat -ErrorAction SilentlyContinue | ForEach-Object { $_.Id }) }
      $first = @{}; foreach ($id in $pids) { try { $first[$id] = (Get-Process -Id $id -ErrorAction Stop).TotalProcessorTime.TotalSeconds } catch {} }
      @{ first = $first; last = $first.Clone(); pat = $pat }
    }
    function Tick($w) {
      foreach ($id in @($w.first.Keys)) { try { $w.last[$id] = (Get-Process -Id $id -ErrorAction Stop).TotalProcessorTime.TotalSeconds } catch {} }
      if ($w.pat) { foreach ($p in @(Get-Process -Name $w.pat -ErrorAction SilentlyContinue)) { if (-not $w.first.ContainsKey($p.Id)) { try { $w.first[$p.Id] = 0.0; $w.last[$p.Id] = $p.TotalProcessorTime.TotalSeconds } catch { $w.first.Remove($p.Id) } } } }
    }
    function Cpu($w) { $t = 0.0; foreach ($id in $w.first.Keys) { $t += $w.last[$id] - $w.first[$id] }; $t }
    # StartBusy: a busy container; its set = the winstub pids 4 s after the run that were not there before it (podman/conmon helpers idle, ~0 CPU).
    function StartBusy([string]$name) {
      $before = StubPids
      $r = TPO $lim @('run', '-d', '--name', $name, $alpine, 'sh', '-c', $spin)
      if ($r.rc -ne 0) { Emit "fair_start_${name}_fail" "$($r.rc) $("$($r.out)" -replace '\s+', ' ')" | Out-Null; return $null }
      Start-Sleep 4
      return ,@(StubPids | Where-Object { $before -notcontains $_ })   # (the comma keeps an empty set from becoming $null)
    }
    function PgTps($r) {
      if ($r.rc -ne 0) { return $(if ($r.rc -eq 'timeout') { 'timeout' } else { "fail(rc $($r.rc) $("$($r.out)".Trim() -replace '\s+', ' '))" }) }
      $l = @("$($r.out)" -split "`n" | Where-Object { $_ -match '^tps = ' })
      $m = @($l | Where-Object { $_ -match 'excluding|without initial' }) + $l
      if ($m.Count -and $m[0] -match 'tps = ([\d.]+)') { $Matches[1] } else { 'fail(no tps line)' }
    }

    # 1. Two busy containers split the CPU (the hot set of A2 = hot stubs that are not A1's).
    RmAll
    $h1 = StartBusy 'fa1'
    if ($null -ne $h1) {
      $h2 = StartBusy 'fa2'
      if ($null -ne $h2) {
        Emit 'fair_a1_stubs' $h1.Count; Emit 'fair_a2_stubs' $h2.Count
        $w1 = Watch $h1; $w2 = Watch $h2; $wa = Watch @() 'winstub-*'; $wr = Watch @() 'runsc'; $t0 = Now
        while ((Now) - $t0 -lt 30) { Start-Sleep 1; Tick $w1; Tick $w2; Tick $wa; Tick $wr }
        Tick $w1; Tick $w2; Tick $wa; Tick $wr
        $c1 = Cpu $w1; $c2 = Cpu $w2; $mx = [math]::Max($c1, $c2)
        Emit 'fair_a1_cpu_s' (F $c1); Emit 'fair_a2_cpu_s' (F $c2)
        Emit 'fair_ratio' $(if ($mx -gt 0) { F ([math]::Min($c1, $c2) / $mx) } else { 'n/a' })
        Emit 'fair_all_stubs_cpu_s' (F (Cpu $wa)); Emit 'fair_runsc_cpu_s' (F (Cpu $wr))
        Emit 'fair_window_s' (F ((Now) - $t0))
      }
    }
    RmAll

    # 2. A busy container next to pgbench (pg stays up for 3).
    $pgOk = $false
    if (Pull $pgImg) {
      $t0 = Now
      $r = TPO $lim @('run', '-d', '--name', 'fpg', '-e', 'POSTGRES_PASSWORD=pw', $pgImg)
      if ($r.rc -ne 0) { Emit 'pg_start_fail' "$($r.rc) $("$($r.out)" -replace '\s+', ' ')" }
      else {
        # (TCP: the entrypoint's temporary server during initdb listens on the socket only)
        while ((Now) - $t0 -lt 300) { if ((TPO 30 @('exec', 'fpg', 'pg_isready', '-h', '127.0.0.1', '-U', 'postgres')).rc -eq 0) { $pgOk = $true; break }; Start-Sleep 2 }
        Emit 'pg_ready_s' $(if ($pgOk) { F ((Now) - $t0) } else { 'timeout' })
      }
    }
    if ($pgOk) {
      $r = TPO 300 @('exec', 'fpg', 'pgbench', '-i', '-s', '10', '-U', 'postgres', 'postgres')
      $pgOk = $r.rc -eq 0; Emit 'pg_init_s' $(if ($pgOk) { F $r.secs } else { "fail(rc $($r.rc))" })
    }
    if ($pgOk) {
      $bench = @('exec', 'fpg', 'pgbench', '-S', '-c', '4', '-j', '4', '-T', '30', '-U', 'postgres', 'postgres')
      for ($i = 1; $i -le 2; $i++) {
        Emit "pg_alone_tps_$i" (PgTps (TPO 120 $bench))
        $hot = StartBusy 'fbusy'
        if ($null -ne $hot) {
          $w = Watch $hot; $wa = Watch @() 'winstub-*'; $wr = Watch @() 'runsc'
          $r = TPO 120 $bench { Tick $w; Tick $wa; Tick $wr }
          Emit "pg_busy_tps_$i" (PgTps $r); Emit "pg_busy_a_stubs_$i" $hot.Count; Emit "pg_busy_a_cpu_s_$i" (F (Cpu $w))
          Emit "pg_busy_all_stubs_cpu_s_$i" (F (Cpu $wa)); Emit "pg_busy_runsc_cpu_s_$i" (F (Cpu $wr)); Emit "pg_busy_window_s_$i" (F $r.secs)
        }
        TPO 120 @('rm', '-f', '-t', '0', 'fbusy') | Out-Null
      }
    }

    # 3. Priority inversion through a guest lock (lockhold: C:\ci\tools\lockhold, built by the job). The iteration count n found
    # alone is passed to the loaded runs, so every case burns the same CPU in the lock.
    $script:lhN = ''
    function LockRun([string]$case, [scriptblock]$tick) {
      $r = TPO $lim (@('exec', 'lh', '/lockhold', '10') + @($script:lhN | Where-Object { $_ })) $tick
      $m = [regex]::Match("$($r.out)", 'lockhold cs_ms p50=(\S+) p90=(\S+) max=(\S+) wait_ms p50=(\S+) p90=(\S+) max=(\S+) rounds=(\d+)')
      if ($r.out -match 'calib n=(\d+)' -and -not $script:lhN) { $script:lhN = $Matches[1] }
      if (-not $m.Success) { Emit "lock_${case}_fail" $(if ($r.rc -eq 'timeout') { 'timeout' } else { "rc $($r.rc) $("$($r.out)".Trim() -replace '\s+', ' ')" }); return }
      $n = 'cs_p50_ms', 'cs_p90_ms', 'cs_max_ms', 'wait_p50_ms', 'wait_p90_ms', 'wait_max_ms', 'rounds'
      for ($k = 0; $k -lt $n.Count; $k++) { Emit "lock_${case}_$($n[$k])" $m.Groups[$k + 1].Value }
      Emit "lock_${case}_calib_n" $script:lhN
    }
    # (the engine does not share C:\ci\tools: the binary is copied into a long-running container; the relative path avoids `C:` read as a container name)
    TPO 60 @('rm', '-f', '-t', '0', 'lh') | Out-Null
    $lhOk = (TPO $lim @('run', '-d', '--name', 'lh', $alpine, 'sleep', '600')).rc -eq 0
    if ($lhOk) {
      Push-Location 'C:\ci\tools\lockhold'
      try { $r = TPO 60 @('cp', 'lockhold', 'lh:/lockhold') } finally { Pop-Location }
      if ($r.rc -ne 0) { $r = TPO 60 @('cp', 'C:\ci\tools\lockhold\lockhold', 'lh:/lockhold') }
      if ($r.rc -eq 0) { $r = TPO 60 @('exec', 'lh', 'chmod', '+x', '/lockhold') }
      $lhOk = $r.rc -eq 0
      if (-not $lhOk) { Emit 'lock_setup_fail' "rc $($r.rc) $("$($r.out)".Trim() -replace '\s+', ' ')" }
    } else { Emit 'lock_setup_fail' 'run lh' }
    if ($lhOk) { LockRun 'alone' $null }
    $hot = StartBusy 'fbusy'
    if ($null -ne $hot -and $lhOk) { LockRun 'busy' $null }
    TPO 120 @('rm', '-f', '-t', '0', 'fbusy') | Out-Null
    if ($pgOk) {
      $hot = StartBusy 'fbusy'
      if ($null -ne $hot -and $lhOk) {
        $bg = PStart @('exec', 'fpg', 'pgbench', '-S', '-c', '4', '-j', '4', '-T', '20', '-U', 'postgres', 'postgres')
        Start-Sleep 3
        LockRun 'busypg' $null
        Emit 'lock_busypg_pgbench_tps' (PgTps (PWait $bg 120 $null))
      }
    } else { Emit 'lock_busypg_fail' 'no postgres' }
    RmAll
    Emit 'fair_done' 1
    Dump 'busyfair'
  }
  { $_ -in 'health', 'healthtrace' } {
    if (-not (Pull $alpine)) { break }
    P rm -f hc 2>&1 | Out-Null
    P run -d --name hc --log-driver k8s-file --health-cmd 'true' --health-interval disable $alpine sleep 1000000 2>&1 | Out-Null
    # (warm-up: the first podman call of each kind after the start patches the binaries)
    P healthcheck run hc 2>&1 | Out-Null
    Dump 'ready'
    # The probe as podman-portable's engine/healthcheck-loop.sh runs it, and its parts, timed in the guest.
    $g = @'
n=$1; c=$2
st() { local a=${EPOCHREALTIME/./} name=$1; shift; "$@" >/dev/null 2>&1; local rc=$? b=${EPOCHREALTIME/./}; echo "GUEST $name $a $b $(( (b - a) / 1000 )) rc=$rc"; }
for ((i = 0; i < n; i++)); do
  st true /bin/true
  st podman-version podman --version
  st inspect podman inspect --format '{{.State.Running}}' "$c"
  st hcrun podman healthcheck run "$c"
  a=${EPOCHREALTIME/./}; podman inspect --format '{{.State.Running}}' "$c" >/dev/null 2>&1; podman healthcheck run "$c" >/dev/null 2>&1; b=${EPOCHREALTIME/./}
  echo "GUEST probe $a $b $(( (b - a) / 1000 )) rc=0"
  [ "$3" = gap ] && sleep 3
done
'@
    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($g -replace "`r`n", "`n")))
    $gn = if ($Kind -eq 'healthtrace') { 3 } else { 10 }
    $gap = if ($Kind -eq 'healthtrace') { 'gap' } else { 'nogap' }
    if ($Kind -eq 'health') {
      foreach ($c in @(@('version', 'version'), @('inspect', 'inspect', 'hc'), @('exec', 'exec', 'hc', 'true'), @('hcrun', 'healthcheck', 'run', 'hc'))) {
        $a = $c[1..($c.Count - 1)]; $t = @(); for ($i = 0; $i -lt $N; $i++) { $s = Now; P @a 2>&1 | Out-Null; $t += if ($LASTEXITCODE -eq 0) { F ((Now) - $s) } else { 'fail' } }
        Emit "api_$($c[0])_s" ($t -join ' ')
      }
      Dump 'api'
    }
    $since = [DateTimeOffset]::UtcNow.AddSeconds(-1).ToUnixTimeSeconds()
    # In the engine's own root (`runsc run` serves no exec): a privileged container chroots into it, as the healthcheck
    # loop's podman sees it (same storage and run state, same Sentry).
    $o = P run --rm --privileged --network host --log-driver k8s-file -v /:/host -e "S=$b64" $alpine sh -c "printf %s `$S | base64 -d > /host/tmp/as.sh; chroot /host bash /tmp/as.sh $gn hc $gap" 2>&1
    $o | Set-Content "$Out\appstart-$Label-guest.txt"
    $byName = [ordered]@{}
    foreach ($l in $o) { if ("$l" -match '^GUEST (\S+) \d+ \d+ (\d+) rc=(\d+)') { $byName[$Matches[1]] = @($byName[$Matches[1]]) + $(if ($Matches[3] -eq '0') { (F ([double]$Matches[2] / 1000)) } else { 'fail' }) } }
    foreach ($k in $byName.Keys) { Emit "guest_${k}_s" (($byName[$k] | Where-Object { $_ }) -join ' ') }
    Dump 'guest'
    Start-Sleep -Seconds 2
    P events --stream=false --since $since --format '{{.TimeNano}} {{.Type}} {{.Status}} {{.Name}}' 2>&1 | Set-Content "$Out\appstart-$Label-events.txt"
    P rm -f -t 0 hc 2>&1 | Out-Null
  }
}
Stop-Job $sampler -ErrorAction SilentlyContinue; Remove-Job $sampler -Force -ErrorAction SilentlyContinue
& "$repo\tools\windows\podman\start-engine.ps1" -Action stop -Runsc $runsc -Work $work -Name ci | Out-Null
New-Item -ItemType Directory -Force "$Out\logs-$Label" | Out-Null
Copy-Item "$work\logs\*" "$Out\logs-$Label\" -Recurse -ErrorAction SilentlyContinue
Get-ChildItem "$work\logs\engine-*.err" -ErrorAction SilentlyContinue | ForEach-Object { Select-String -Path $_.FullName -Pattern '^PROFSTATS' | ForEach-Object { $_.Line } } |
  Set-Content "$Out\as-$Label-99-final.txt"
exit 0
