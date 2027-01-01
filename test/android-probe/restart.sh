#!/bin/bash
# Restart gate: once booted, kill system_server (SIGTERM, as `kill PID`) and
# require that it comes back: a new pid that stays up 30 s, start_count bumped,
# no new fatal exception in the system process (boot_progress_ams_ready is only
# logged: the events ring buffer wraps over a long run, so its count is no baseline),
# and `am start -W` Settings answers ok. Run last (it restarts the framework).
# restart.sh CONTAINER DIR writes DIR/gates.txt (first line "restart: PASS|FAIL
# ...") and evidence: apexd's idle exit before the kill, the /apex mounts with
# their sources and loop backing files, apexd's lines from the kernel log (the
# lazily restarted apexd rebuilds its package list from /proc/mounts).
# Never fails.
c=$1 d=$2; mkdir -p "$d"
APATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin
dx() { timeout "${2:-40}" docker exec -e PATH=$APATH "$c" /system/bin/sh -c "$1" 2>&1 | tr -d '\r'; }
G="$d/gates.txt"; L="$d/restart-log.txt"; : > "$L"
log() { echo "$(date +%T) $*" >> "$L"; }
fatal() { dx 'logcat -d -b crash' 30 | grep -c 'FATAL EXCEPTION IN SYSTEM PROCESS'; }
amsready() { dx 'logcat -d -b events' 30 | grep -c 'boot_progress_ams_ready'; }
mounts() {  # the /apex mounts as /proc/mounts shows them, and the loop backing files apexd resolves them by
  dx 'grep " /apex/" /proc/mounts; for f in /sys/block/loop*/loop/backing_file; do echo "$f: $(cat $f 2>&1)"; done' 30
}
if [ "$(dx 'getprop sys.boot_completed')" != 1 ]; then
  echo "restart: SKIP (not booted)" > "$G"; cat "$G"; exit 0
fi
# The boot apexd keeps its package list in memory; only a lazily restarted one reads /proc/mounts.
# Natively it exits about 50 s after boot once nobody holds apexservice. If it is still up after
# 120 s, ask system_server's runtime for a GC (SIGUSR1: ART collects, so dropped binder proxies
# release their refs) and wait 30 s more: tells a lingering Java ref from a ref the kernel keeps.
t0=$(date +%s); idle="still running after 120 s"
while [ $(( $(date +%s) - t0 )) -lt 120 ]; do
  [ "$(dx 'getprop init.svc.apexd')" = running ] || { idle="stopped $(( $(date +%s) - t0 )) s into the wait"; break; }
  sleep 5
done
if [ "$(dx 'getprop init.svc.apexd')" = running ]; then
  dx 'kill -USR1 $(pidof system_server)'; t1=$(date +%s); idle="$idle; after GC:"
  while [ $(( $(date +%s) - t1 )) -lt 30 ] && [ "$(dx 'getprop init.svc.apexd')" = running ]; do sleep 3; done
  if [ "$(dx 'getprop init.svc.apexd')" = running ]; then idle="$idle still running (pid $(dx 'getprop init.svc_debug_pid.apexd'))"
  else idle="$idle stopped $(( $(date +%s) - t1 )) s after SIGUSR1"; fi
fi
log "apexd before kill: $idle"
mounts > "$d/mounts-before.txt"
old=$(dx 'pidof system_server'); sc0=$(dx 'getprop sys.system_server.start_count'); f0=$(fatal); a0=$(amsready)
log "kill system_server $old (start_count $sc0, fatal lines $f0, ams_ready $a0)"
dx "kill $old"
# wait for a new pid that stays the same for 30 s (a crash loop changes it every few seconds)
t0=$(date +%s); pids="" new="" since=0
while [ $(( $(date +%s) - t0 )) -lt 300 ]; do
  p=$(dx 'pidof system_server')
  if [ -n "$p" ] && [ "$p" != "$old" ]; then
    [ "$p" = "$new" ] || { new=$p; since=$(date +%s); pids="$pids $p"; log "system_server pid $p"; }
    [ $(( $(date +%s) - since )) -ge 30 ] && break
  fi
  sleep 2
done
stable=no; [ -n "$new" ] && [ $(( $(date +%s) - since )) -ge 30 ] && stable=yes
am=$(dx 'am start -W -n com.android.settings/.Settings 2>&1' 180); echo "$am" > "$d/am-start.txt"
st=$(echo "$am" | grep -m1 '^Status:'); tt=$(echo "$am" | grep -m1 -E '^(TotalTime|Error)')
now=$(dx 'pidof system_server'); sc1=$(dx 'getprop sys.system_server.start_count'); f1=$(fatal); a1=$(amsready)
mounts > "$d/mounts-after.txt"
dx 'logcat -d -b kernel' 60 | grep -E 'apexd|Service .apexd|service .apexd' > "$d/apexd-kernel.txt"
dx 'logcat -d -b crash' 30 > "$d/logcat-crash.txt"
dx 'logcat -d -b main,system' 120 | grep -E 'PackageManager|ApexManager|permissions manager' | tail -200 > "$d/pms.txt"
# what servicemanager still lists (a service of the dead system_server left registered answers
# with a dead reply), and the framework's own log since the kill
dx 'service list' 60 > "$d/service-list.txt"
dx 'logcat -d -b main,system -t 6000' 120 > "$d/logcat-tail.txt"
first=$(dx 'logcat -d -b crash' 30 | grep -A1 'FATAL EXCEPTION IN SYSTEM PROCESS' | grep -v -e FATAL -e '^--$' | sed -n "$((f0 + 1))p" | cut -c1-200)
ok=PASS why=""
[ "$stable" = yes ] || { ok=FAIL; why="$why no stable pid;"; }
[ "$now" = "$new" ] || { ok=FAIL; why="$why pid changed after am start;"; }
[ "${sc1:-0}" -gt "${sc0:-0}" ] 2>/dev/null || { ok=FAIL; why="$why start_count not bumped;"; }
[ "${f1:-0}" = "${f0:-0}" ] || { ok=FAIL; why="$why $(( f1 - f0 )) new fatal;"; }
[ "$st" = "Status: ok" ] || { ok=FAIL; why="$why am start: ${st:-no status};"; }
{
  echo "restart: $ok${why:+ (${why% ;})}"
  echo "system_server: killed $old; pids since:$pids; stable 30 s: $stable; now ${now:-none}"
  echo "start_count: $sc0 -> $sc1; boot_progress_ams_ready: $a0 -> $a1; boot_completed: $(dx 'getprop sys.boot_completed')"
  echo "am start: $st $tt"
  echo "new fatal in system process: $(( ${f1:-0} - ${f0:-0} )); first: ${first:-none}"
  echo "apexd before kill: $idle"
  echo "apexd restored: $(grep -E 'packages restored' "$d/apexd-kernel.txt" | tail -1 | sed 's/.*apexd *: //')"
  echo "apex mount source: $(head -1 "$d/mounts-before.txt" | cut -d' ' -f1-3)"
} > "$G"
cat "$G"
exit 0
