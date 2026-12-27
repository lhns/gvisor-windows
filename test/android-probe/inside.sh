#!/bin/bash
# Ask a running redroid container (name $1) what is up; files go to $2.
# With $3 = quick, only the gate files (called in a loop while it boots).
# A file is replaced only by an answer from a running container, so an early
# snapshot survives a container that has since rebooted. checks.txt holds the
# milestone 3 gates: servicemanager answers, HALs on hwbinder, APEXes active.
# Never fails.
c=$1 d=$2 mode=${3:-full}; mkdir -p "$d"
APATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin
x() {  # x FILE CMD [TIMEOUT]
  local o; o=$(timeout "${3:-60}" docker exec -e PATH=$APATH "$c" /system/bin/sh -c "$2" 2>&1)
  case $o in ''|'Error response from daemon'*|*'OCI runtime exec failed'*) return 1 ;; esac
  printf '%s\n' "$o" > "$d/$1"
}
x getprop.txt getprop 20
x service-list.txt 'service list' 20
x lshal.txt 'lshal --neat -i 2>&1' 20
x apex-info-list.txt 'cat /apex/apex-info-list.xml' 20
if [ "$mode" = full ]; then
  x ps.txt 'ps -A -o PID,PPID,USER,STAT,NAME'
  x apex-ls.txt 'ls /apex'
  x mount.txt mount
  x logcat.txt 'logcat -d -b all' 120
fi
{
  echo "service list: $(grep -cE '^[0-9]+\s' "$d/service-list.txt" 2>/dev/null) services; first line: $(head -1 "$d/service-list.txt" 2>/dev/null)"
  echo "lshal: $(grep -c '::' "$d/lshal.txt" 2>/dev/null) entries; first line: $(head -1 "$d/lshal.txt" 2>/dev/null)"
  echo "apex-info-list: $(grep -o '<apex-info ' "$d/apex-info-list.txt" 2>/dev/null | wc -l) entries, $(grep -o 'isActive="true"' "$d/apex-info-list.txt" 2>/dev/null | wc -l) active"
  for p in sys.boot_completed apexd.status init.svc.apexd init.svc.servicemanager init.svc.hwservicemanager \
           init.svc.vold init.svc.zygote init.svc.bpfloader init.svc.netd init.svc.surfaceflinger; do
    echo "$p=$(grep -F "[$p]" "$d/getprop.txt" 2>/dev/null | sed 's/.*: \[\(.*\)\]/\1/')"
  done
  echo "services running: $(grep -c '\[init\.svc\.[^]]*\]: \[running\]' "$d/getprop.txt" 2>/dev/null)"
  echo "as of: $(stat -c %y "$d/getprop.txt" 2>/dev/null)"
} > "$d/checks.txt"
[ "$mode" = full ] && cat "$d/checks.txt"
exit 0
