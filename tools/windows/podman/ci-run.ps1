# Runs as the standard CI user: starts the engine in runsc and the acceptance test against it.
param([Parameter(Mandatory)][string]$Root, [string]$StorageDriver = 'overlay', [string]$Only = 'all', [string]$FsMode = 'default', [string]$Java = '0')
$ErrorActionPreference = 'Continue'
. "$PSScriptRoot\lib.ps1"   # Find-Podman, Engine-Url, Set-Leg
# A "-notextdata" suffix (native-notextdata) scans data in executable segments as code, as before ADR 0029.
$appcontainer = $FsMode -like '*-appcontainer'   # AppContainer stubs (WINSTUB_SANDBOX=appcontainer, results 3z)
$FsMode = $FsMode -replace '-appcontainer$', ''
$noreserve = $FsMode -like '*-noreserve'
$FsMode = $FsMode -replace '-noreserve$', ''
if ($FsMode -like '*-notextdata') { $FsMode = $FsMode -replace '-notextdata$', ''; $env:WINSTUB_TEXTDATA = '0' }
# A "-jvmdiag" suffix adds JVM variants (no JIT, C1 only) to the Java check (results 2x).
if ($FsMode -like '*-jvmdiag') { $FsMode = $FsMode -replace '-jvmdiag$', ''; $env:JVM_DIAG = '1' }
# The storage driver is overlay (ADR 0021); a "-vfs" suffix on a mode (native-vfs, rewrite-vfs) selects vfs. A "-overlay" suffix (native-overlay)
# is still accepted.
if ($FsMode -like '*-vfs') { $FsMode = $FsMode -replace '-vfs$', ''; $StorageDriver = 'vfs' }
if ($FsMode -like '*-overlay') { $FsMode = $FsMode -replace '-overlay$', ''; $StorageDriver = 'overlay' }
# Engine settings of the platform under test.
# (rewrite-fxsave: rewrite mode as on a CPU without XSAVE, the development VM: no XSAVE or AVX for the guest)
if ($FsMode -in 'native', 'rewrite', 'rewrite-fxsave') { Set-Leg $FsMode }
if ($noreserve) { $env:WINSTUB_RESERVE_CREATE = '0' } # ADR 0035 (after Set-Leg, which clears it)
if ($appcontainer) { $env:WINSTUB_SANDBOX = 'appcontainer' }
if ($FsMode -eq 'native-replace') { $env:WINSTUB_FSMODE = 'native'; $env:WINSTUB_REPLACE_STALLED = '1' }
# Step 5 diagnostics (docs/results/2r-step5-overlay.md): native mode plus a probe in the build (state of /dev/null and the mounts when apt fails);
# native-diag adds the runsc strace of the file system calls of the whole sandbox (large logs).
if ($FsMode -eq 'native-probe' -or $FsMode -eq 'native-diag') { $env:WINSTUB_FSMODE = 'native'; $env:ACC_STEP5_PROBE = '1' }
if ($FsMode -eq 'native-diag') { $env:RUNSC_EXTRA_FLAGS = '--strace --strace-syscalls=mknod,mknodat,open,openat,chmod,fchmod,fchmodat,setuid,setresuid,setgid,setresgid,setgroups,execve,mount,umount2,unshare,setns,pivot_root,chroot,rename,renameat,renameat2,symlink,symlinkat,link,linkat,unlink,unlinkat,rmdir,mkdir,mkdirat,stat,lstat,newfstatat,statx,access,faccessat,faccessat2,readlink,readlinkat,getdents64' }
if ($FsMode -eq 'goavx512off') { $env:ENGINE_GODEBUG = 'cpu.avx512=off' }
# State of the platform (goroutines, stub threads, debug-event counts) 20 s after the start, while the engine is still coming up.
New-Item -ItemType Directory -Force "$Root\std\engine\logs" | Out-Null
$env:RUNSC_HANG_DUMP = "$Root\std\engine\logs\state-20s.txt:20"
"fsmode=$FsMode WINSTUB_FSMODE=$env:WINSTUB_FSMODE WINSTUB_FPMODE=$env:WINSTUB_FPMODE WINSTUB_RESERVE_CREATE=$env:WINSTUB_RESERVE_CREATE WINSTUB_SANDBOX=$env:WINSTUB_SANDBOX"
$acceptStart = Get-Date
$repo = (Resolve-Path "$PSScriptRoot\..\..\..").Path
$work = "$Root\std"; New-Item -ItemType Directory -Force $work, "$work\share" | Out-Null
$podman = Find-Podman $Root
$docker = (Get-ChildItem "$Root\tools" -Recurse -Filter docker.exe | Select-Object -First 1).FullName
$env:DOCKER_CONFIG = "$Root\tools\dockercfg"
& $podman --version; & $docker --version
# Probe: does a child of the ConPTY of ttydrive see consoles on its standard handles?
& "$Root\bin\ttydrive.exe" -hello-after 600s -timeout 60s -- 'C:\Program Files\PowerShell\7\pwsh.exe' -NoProfile -Command '"redirected in/out/err: " + [Console]::IsInputRedirected + "," + [Console]::IsOutputRedirected + "," + [Console]::IsErrorRedirected; exit 0' | Tee-Object -Append "$work\tty-probe.log"
$ctl = "$work\engine-ctl.ps1"
@"
param([string]`$Action = 'start')
& '$repo\tools\windows\podman\start-engine.ps1' -Action `$Action -Runsc '$Root\bin\runsc.exe' -Work '$work\engine' -Image '$Root\podman.erofs' -Share '$work\share' -Name ci -StorageDriver $StorageDriver -Podman '$podman'
"@ | Set-Content $ctl
try { & $ctl -Action start } catch { Write-Host "engine start failed: $_" }
if ($LASTEXITCODE -ne 0 -and -not (Test-Path "$work\engine\runsc.pid")) { Write-Host 'engine did not start' }
# Which network backend and firewall driver netavark will use (needed for -p), recorded in the log.
$steps = if ($Only -and $Only -ne 'all') { [int[]]($Only -split "[, ]+" | Where-Object { $_ }) } else { 1..10 }
$purl = Unix-Url (Get-Content "$work\engine\sock.path" -ErrorAction SilentlyContinue)
& $podman --url $purl info --format '{{.Host.NetworkBackend}} {{.Host.NetworkBackendInfo.Package}} {{.Version.Version}} rootless={{.Host.Security.Rootless}} cgroup={{.Host.CgroupManager}}'
# Storage driver and c/storage's native-diff probe result (docs/results/2s-overlay-default.md).
$graph = & $podman --url $purl info --format '{{.Store.GraphDriverName}}: {{.Store.GraphStatus}}'
"graph: $graph"
$nativeDiffFail = $StorageDriver -eq 'overlay' -and "$graph" -notmatch 'Native Overlay Diff:\s*true'
if ($nativeDiffFail) { Write-Host 'native overlay diff is not true' }
& "$repo\test\e2e\podman-acceptance\run.ps1" -Podman $podman -Docker $docker -PodmanUrl $purl -Pipe podman-ci -ShareDir "$work\share" `
  -Only $steps -EngineCtl $ctl -TtyDrive "$Root\bin\ttydrive.exe" -ResultsDir "$work\results"
$rc = $LASTEXITCODE
if ($nativeDiffFail) {
  # (the acceptance step does not fail the job; the required-steps gate reads steps.txt)
  if ($rc -eq 0) { $rc = 1 }
  "NATIVEDIFF FAIL: $graph" | Tee-Object -Append "$work\results\steps.txt"
}
"acceptance seconds: $([int]((Get-Date) - $acceptStart).TotalSeconds)"
# HTTPS from a container (results 3n): curl with OpenSSL failed the handshake (rc=35) in the rewrite modes.
# Five tries each on the default network and on the host network; every try must get the registry's 401.
$tls = @()
foreach ($net in 'default', 'host') {
  $na = if ($net -eq 'host') { @('--network', 'host') } else { @() }
  $o = & $podman --url $purl run --rm @na --entrypoint sh docker.io/curlimages/curl:8.10.1 -c 'for i in 1 2 3 4 5; do c=$(curl -sS -m 20 -o /dev/null -w "%{http_code}" https://mirror.gcr.io/v2/ 2>/tmp/e); echo "try $i rc=$? http=$c $(tail -c 300 /tmp/e)"; done' 2>&1 | Out-String
  $o
  $tls += "$net $(([regex]::Matches($o, 'rc=0 http=401')).Count)/5"
}
$tlsOk = ($tls | Where-Object { $_ -notmatch ' 5/5$' }).Count -eq 0
"TLS $(if ($tlsOk) { 'PASS' } else { 'FAIL' }) mode $($FsMode): $($tls -join ', ')" | Tee-Object -Append "$work\results\steps.txt"
# Java (results 2w, 2x): java -version, javac, threads, GC pressure and jshell in the JDK image (java-check.sh).
# The script goes in base64 on the command line; the output must hold every line of java-check.expected.
if ($Java -eq '1') {
  $jt = Get-Date
  $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(((Get-Content -Raw "$PSScriptRoot\java-check.sh") -replace "`r", '')))  # (the checkout may have CRLF)
  $o = & $podman --url $purl run --rm -e "JVM_DIAG=$env:JVM_DIAG" docker.io/library/eclipse-temurin:21-jdk sh -c "echo $b64 | base64 -d >/tmp/c.sh && sh /tmp/c.sh" 2>&1 | Out-String
  $want = @(Get-Content "$PSScriptRoot\java-check.expected" | Where-Object { $_ })  # (the java-linux job checks them on Linux)
  $miss = @($want | Where-Object { -not $o.Contains($_) })
  $ok = $miss.Count -eq 0 -and $o -notmatch 'hs_err_'
  "JAVA $(if ($ok) { 'PASS' } else { 'FAIL' }) mode $FsMode, $([int]((Get-Date) - $jt).TotalSeconds) s$(if ($miss) { '; missing: ' + ($miss -join ' | ') })" | Tee-Object -Append "$work\results\steps.txt"
  $o | Tee-Object -Append "$work\results\java.txt"
}
try { & $ctl -Action stop } catch { }
exit $rc
