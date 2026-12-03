# Runs as the standard CI user: `run -i --rm alpine cat` with stdin from a file, $Count times, against an engine
# started by start-engine.ps1 (podman-portable's step 8 hang, 1 in about 13 acceptances). On the first hang it writes
# the Sentry's goroutines, the guest's processes and sockets and the engine's container list; at the end, if anything
# hung, podman's own goroutines (SIGQUIT to the engine, into its log). Arms: podman-unix (the launcher's docker shim:
# podman.exe over the unix socket) and docker-pipe (docker CLI over the named pipe; it cannot dial unix sockets on
# Windows); a "-tcp" suffix forwards guest TCP 8888 instead of the guest socket /run/podman/podman.sock.
param([Parameter(Mandatory)][string]$Root, [string]$FsMode = 'native', [string]$Arm = 'podman-unix', [int]$Count = 200, [int]$Timeout = 45, [int]$MaxHangs = 3)
$ErrorActionPreference = 'Continue'
. "$PSScriptRoot\lib.ps1"
if ($FsMode -in 'native', 'rewrite', 'rewrite-fxsave') { Set-Leg $FsMode }
$work = "$Root\std"; $out = "$work\results"
New-Item -ItemType Directory -Force $work, $out, "$work\share" | Out-Null
$env:RUNSC_MEM_DUMP = '1'   # memdump -stacks on a hang
$runsc = "$Root\bin\runsc.exe"
$podman = Find-Podman $Root
$docker = (Get-ChildItem "$Root\tools" -Recurse -Filter docker.exe | Select-Object -First 1).FullName
$env:DOCKER_CONFIG = "$Root\tools\dockercfg"
$tcp = $Arm -like '*-tcp'
& "$PSScriptRoot\start-engine.ps1" -Action start -Runsc $runsc -Work "$work\engine" -Image "$Root\podman.erofs" -Share "$work\share" -Name ci -Podman $podman -GuestSocket:(-not $tcp)
$purl = Engine-Url "$work\engine"
$alpine = 'mirror.gcr.io/library/alpine:3.20'
& $podman --url $purl pull -q $alpine
$in = "$out\stdin.txt"; [IO.File]::WriteAllText($in, "hi`n")
$exe, $argv = switch -Wildcard ($Arm) {
  'podman-unix*' { $podman, @('--url', $purl) }
  'docker-pipe*' { $docker, @('-H', 'npipe:////./pipe/podman-ci') }
  default { throw "unknown arm $Arm" }
}
$argv += @('run', '-i', '--rm', $alpine, 'cat')
$log = "$out\loop.log"

function Dump-Hang([int]$i) {
  $p = "$out\hang-$i"
  & $runsc memdump -stacks podman-ci $p *> "$p-memdump.txt"
  & $runsc ps podman-ci *> "$p-runsc-ps.txt"
  & $runsc exec podman-ci sh -c 'ps -eo pid,ppid,stat,etime,args; for d in /proc/[0-9]*; do s=$(ls -l $d/fd 2>/dev/null | grep -c socket); [ "$s" -gt 0 ] && echo "== ${d#/proc/} $(tr "\0" " " < $d/cmdline | cut -c1-150): $s sockets" && ls -l $d/fd 2>/dev/null | grep socket; done; echo == /proc/net/unix; cat /proc/net/unix' *> "$p-guest.txt"
  & $podman --url $purl ps -a --format '{{.ID}} {{.State}} {{.Status}} {{.Command}}' *> "$p-podman-ps.txt"
}

$ok = 0; $hang = 0; $fail = 0; $secs = @()
for ($i = 1; $i -le $Count -and $hang -lt $MaxHangs; $i++) {
  $o = "$out\it.out"; $e = "$out\it.err"
  $t0 = Get-Date
  $p = Start-Process -FilePath $exe -ArgumentList $argv -NoNewWindow -PassThru -RedirectStandardOutput $o -RedirectStandardError $e -RedirectStandardInput $in
  $null = $p.Handle
  if (-not $p.WaitForExit($Timeout * 1000)) {
    $hang++
    "HANG $i after $Timeout s; out '$((Get-Content -Raw $o) -replace '\s+$')' err '$((Get-Content -Raw $e) -replace '\s+$')'" | Tee-Object -Append $log
    if ($hang -eq 1) { Dump-Hang $i }
    $p.Kill($true); $exited = $p.WaitForExit(10000)
    $left = @(Get-Process -Name podman, docker -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name) $($_.Id)" })
    "  killed: exited=$exited, client processes left: $($left -join ', ')" | Tee-Object -Append $log
    continue
  }
  $secs += ((Get-Date) - $t0).TotalSeconds
  $got = (Get-Content -Raw $o) -replace '\s+$'
  if ($p.ExitCode -eq 0 -and $got -eq 'hi') { $ok++ } else {
    $fail++
    if ($fail -le 5) { "FAIL $i exit $($p.ExitCode) out '$got' err '$((Get-Content -Raw $e) -replace '\s+$')'" | Tee-Object -Append $log }
  }
}
$med = if ($secs) { ($secs | Sort-Object)[[int]($secs.Count / 2)] } else { 0 }
$line = "LOOP $FsMode $Arm ok=$ok hang=$hang fail=$fail of $($i - 1) (median $([math]::Round($med, 1)) s)"
$line | Tee-Object -Append $log | Tee-Object -FilePath "$out\steps.txt"
if ($hang) {
  # podman's goroutines, written to the engine log; the stuck attach handlers of the hangs are still there.
  & $runsc memdump -stacks podman-ci "$out\end" *> "$out\end-memdump.txt"
  & $runsc kill podman-ci QUIT *> $null
  Start-Sleep -Seconds 10
}
try { & "$PSScriptRoot\start-engine.ps1" -Action stop -Runsc $runsc -Work "$work\engine" -Name ci } catch { }
if ($hang -or $fail) { exit 1 }
exit 0
