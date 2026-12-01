# Memory of the Podman engine at five points (host counters, then a Sentry dump; the last dump also frees the heap) (started, after the first container, idle 30 s, after a container of execs and files, idle 20 s after it), as the standard CI user
# (docs/results/1v-engine-memory.md). Root: erofs image (erofs), unpacked folder with the memory overlay (folder) or
# without an overlay (folder-none, writes go to the folder); erofs-rewrite is erofs in the rewrite fs mode; a -norelease variant turns the idle heap release off. Results and Sentry dumps (runsc memdump) go to -Out.
param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Variant, [Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Continue'
$repo = (Resolve-Path "$PSScriptRoot\..\..\..").Path
$runsc = "$Root\bin\runsc.exe"
$podman = (Get-ChildItem "$Root\tools" -Recurse -Filter podman.exe | Select-Object -First 1).FullName
$work = "$Root\std\engine"
New-Item -ItemType Directory -Force $Out | Out-Null
$img = 'mirror.gcr.io/library/alpine:3.20'

function SysCommitMB { $o = Get-CimInstance Win32_OperatingSystem; [int](($o.TotalVirtualMemorySize - $o.FreeVirtualMemory) / 1KB) }
function Tree([int]$rootPid) {
  $all = Get-CimInstance Win32_Process
  $ids = [System.Collections.Generic.HashSet[uint32]]::new(); [void]$ids.Add($rootPid)
  do { $n = $ids.Count; foreach ($p in $all) { if ($ids.Contains($p.ParentProcessId)) { [void]$ids.Add($p.ProcessId) } } } while ($ids.Count -ne $n)
  Get-Process -Id ([int[]]$ids) -ErrorAction SilentlyContinue
}
function Point([string]$name, [switch]$Free) {
  $rpid = [int](Get-Content "$work\runsc.pid")
  $ps = @(Tree $rpid)   # host counters first: memdump -free returns the free heap
  $r = $ps | Where-Object Id -eq $rpid
  $stubs = @($ps | Where-Object { $_.ProcessName -like '*stub*' })
  $sws = ($stubs | Measure-Object WorkingSet64 -Sum).Sum; $spriv = ($stubs | Measure-Object PrivateMemorySize64 -Sum).Sum
  $others = @($ps | Where-Object { $_.Id -ne $rpid -and $_.ProcessName -notlike '*stub*' } | ForEach-Object { "$($_.ProcessName) $([int]($_.WorkingSet64/1MB))" }) -join ', '
  Write-Host ("MEMORY {0} {1}: runsc working set {2} MB, private {3} MB, peak WS {4} MB; {5} stubs working set {6} MB (shared pages counted per stub), private {7} MB; system commit {8} MB (baseline {9}); other: {10}" -f
    $Variant, $name, [int]($r.WorkingSet64 / 1MB), [int]($r.PrivateMemorySize64 / 1MB), [int]($r.PeakWorkingSet64 / 1MB), $stubs.Count, [int]($sws / 1MB), [int]($spriv / 1MB), (SysCommitMB), $script:base, $others)
  $a = @('memdump'); if ($Free) { $a += '-free' }
  $d = Start-Process -FilePath $runsc -ArgumentList ($a + @('podman-ci', "$Out\$Variant-$name")) -NoNewWindow -PassThru
  if (-not $d.WaitForExit(90000)) { Write-Host "memdump ${name}: no answer in 90 s"; $d.Kill() }
  Get-Content "$Out\$Variant-$name.txt" -ErrorAction SilentlyContinue | ForEach-Object { "  $_" } | Write-Host
}

$script:base = SysCommitMB
$env:RUNSC_MEM_DUMP = '1'
# Goroutine stacks 150 s after the start (after the idle point), in case a dump hangs.
$env:RUNSC_HANG_DUMP = "$Out\$Variant-stacks-150s.txt:150"
$ctl = @{ Runsc = $runsc; Work = $work; Name = 'ci'; Podman = $podman; Quiet = $true }
switch ($Variant) {
  'erofs' { $ctl.Image = "$Root\podman.erofs" }
  'erofs-rewrite' { $ctl.Image = "$Root\podman.erofs"; $env:WINSTUB_FSMODE = 'rewrite' }
  'erofs-norelease' { $ctl.Image = "$Root\podman.erofs"; $env:RUNSC_IDLE_HEAP_RELEASE = '0' }
  'erofs-rewrite-norelease' { $ctl.Image = "$Root\podman.erofs"; $env:WINSTUB_FSMODE = 'rewrite'; $env:RUNSC_IDLE_HEAP_RELEASE = '0' }
  'folder' { $ctl.Rootfs = "$Root\rootfs" }
  'folder-none' { $ctl.Rootfs = "$Root\rootfs"; $env:RUNSC_EXTRA_FLAGS = '--overlay2=none' }
  default { throw "unknown variant $Variant" }
}
$sw = [Diagnostics.Stopwatch]::StartNew()
try { & "$repo\tools\windows\podman\start-engine.ps1" @ctl } catch { Write-Host "engine start failed: $_"; exit 1 }
Write-Host "engine answers after $([int]$sw.Elapsed.TotalSeconds) s"
$url = 'unix://' + ((Get-Content "$work\sock.path") -replace '^[A-Za-z]:', '' -replace '\\', '/')
Point 'started'
$o = & $podman --url $url run --rm $img echo ok 2>&1
Write-Host "podman run: $o"
Point 'first-container'
& $podman --url $url run --rm $img sh -c 'head -8 /proc/meminfo' 2>&1 | Write-Host
Start-Sleep 30
Point 'idle30'
# Work that grows the Sentry heap (execs, files), then idle: the idle release (runsc/boot/idleheap_windows.go,
# results 3h) should have returned the free heap by idle20; -free there gives the floor.
& $podman --url $url run --rm $img sh -c 'i=0; while [ $i -lt 1500 ]; do /bin/true; i=$((i+1)); done; mkdir /t; i=0; while [ $i -lt 5000 ]; do echo x > /t/$i; i=$((i+1)); done; ls /t | wc -l' 2>&1 | Write-Host
Point 'after-work'
Start-Sleep 20
Point 'idle20' -Free
Start-Sleep ([math]::Max(0, 165 - $sw.Elapsed.TotalSeconds))   # let the stack dump happen
& "$repo\tools\windows\podman\start-engine.ps1" -Action stop -Runsc $runsc -Work $work -Name ci
exit 0
