#!/bin/bash
# Ask a running redroid container (name $1) what is up; files go to $2.
# With $3 = quick, only the gate files (called in a loop while it boots).
# A file is replaced only by an answer from a running container, so an early
# snapshot survives a container that has since rebooted. checks.txt holds the
# milestone 3 gates: servicemanager answers, HALs on hwbinder, APEXes active.
# Why an answer was dropped (rc, head of its output) goes to errors.txt.
# With $3 = tombs, only copy /data/tombstones and /data/anr to $d/tombstones.
# Never fails.
c=$1 d=$2 mode=${3:-full}; mkdir -p "$d"
APATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin
x() {  # x FILE CMD [TIMEOUT]
  local o rc; o=$(timeout "${3:-60}" docker exec -e PATH=$APATH "$c" /system/bin/sh -c "$2" 2>&1); rc=$?
  [ $rc != 0 ] || [ -z "$o" ] && printf '%s %s: rc=%s bytes=%s head: %s\n' "$(date +%T)" "$1" "$rc" "${#o}" "$(printf %s "$o" | head -c 300 | tr '\n' ' ')" >> "$d/errors.txt"
  case $o in ''|'Error response from daemon'*|*'OCI runtime exec failed'*) return 1 ;; esac
  printf '%s\n' "$o" > "$d/$1"
}
tombs() {  # copy the tombstones and ANR traces out, one exec per file
  local f t="$d/tombstones"; mkdir -p "$t"
  for f in $(timeout 30 docker exec -e PATH=$APATH "$c" /system/bin/sh -c 'ls -d /data/tombstones/* /data/anr/* 2>/dev/null' 2>>"$d/errors.txt"); do
    timeout 60 docker exec -e PATH=$APATH "$c" /system/bin/cat "$f" > "$t/$(echo "${f#/data/}" | tr / _)" 2>>"$d/errors.txt"
  done
}
[ "$mode" = tombs ] && { tombs; exit 0; }
x getprop.txt getprop 20
x service-list.txt 'service list' 20
x lshal.txt 'lshal --neat -i 2>&1' 20
x apex-info-list.txt 'cat /apex/apex-info-list.xml' 20
if [ "$mode" = full ]; then
  # Milestone 5: start an app once booted; the gate is am's Status plus a resumed
  # activity and a screencap that is not blank. net.txt: the routing state netd set up.
  if grep -q '^\[sys.boot_completed\]: \[1\]' "$d/getprop.txt" 2>/dev/null; then
    x am-start.txt 'date +%s.%N; am start -W -n com.android.settings/.Settings 2>&1; date +%s.%N' 180
    sleep 5
    x activities.txt 'dumpsys activity activities' 60
    x window.txt 'dumpsys window windows' 60
    x sf.txt 'dumpsys SurfaceFlinger' 60
    timeout 60 docker exec -e PATH=$APATH "$c" /system/bin/sh -c 'screencap -p /data/local/tmp/sc.png && cat /data/local/tmp/sc.png' > "$d/screencap.png" 2>>"$d/errors.txt"
  fi
  x net.txt 'for c in "ip rule" "ip -6 rule" "ip route show table all" "ip -6 route show table all" "ip addr" "ls /sys/class/net"; do echo "## $c"; $c 2>&1; done' 30
  bash "$(dirname "$0")/net.sh" "$c" "$d"
  x connectivity.txt 'dumpsys connectivity' 60
  x ps.txt 'ps -A -o PID,PPID,USER,STAT,NAME'
  x apex-ls.txt 'ls /apex'
  x mount.txt mount
  x logcat.txt 'logcat -d -b all' 120
  x logcat-crash.txt 'logcat -d -b crash' 30
  tombs
  bash "$(dirname "$0")/verify.sh" "$c" "$d"  # ADR 0079 M4: last, it toggles netd state
fi
{
  echo "service list: $(grep -cE '^[0-9]+\s' "$d/service-list.txt" 2>/dev/null) services; first line: $(head -1 "$d/service-list.txt" 2>/dev/null)"
  echo "lshal: $(grep -c '::' "$d/lshal.txt" 2>/dev/null) entries; first line: $(head -1 "$d/lshal.txt" 2>/dev/null)"
  echo "apex-info-list: $(grep -o '<apex-info ' "$d/apex-info-list.txt" 2>/dev/null | wc -l) entries, $(grep -o 'isActive="true"' "$d/apex-info-list.txt" 2>/dev/null | wc -l) active"
  for p in sys.boot_completed apexd.status init.svc.apexd init.svc.servicemanager init.svc.hwservicemanager \
           init.svc.vold init.svc.zygote init.svc.bpfloader init.svc.netd init.svc.surfaceflinger; do
    echo "$p=$(grep -F "[$p]" "$d/getprop.txt" 2>/dev/null | sed 's/.*: \[\(.*\)\]/\1/')"
  done
  echo "am start: $(grep -m1 '^Status:' "$d/am-start.txt" 2>/dev/null) $(grep -m1 -E '^(Error|TotalTime)' "$d/am-start.txt" 2>/dev/null)"
  echo "resumed: $(grep -m1 -E 'topResumedActivity|mResumedActivity|ResumedActivity:' "$d/activities.txt" 2>/dev/null | sed 's/^ *//')"
  echo "screencap: $(stat -c %s "$d/screencap.png" 2>/dev/null) bytes"
  echo "net: $(sed -e 's/^ip rule //' "$d/net-checks.txt" 2>/dev/null | tr '\n' ';')"
  echo "services running: $(grep -c '\[init\.svc\.[^]]*\]: \[running\]' "$d/getprop.txt" 2>/dev/null)"
  echo "as of: $(stat -c %y "$d/getprop.txt" 2>/dev/null)"
} > "$d/checks.txt"
[ "$mode" = full ] && cat "$d/checks.txt"
exit 0
