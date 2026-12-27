#!/bin/bash
# Ask a running redroid container (name $1) what is up; files go to $2.
# checks.txt holds the milestone 3 gates: servicemanager answers, HALs on
# hwbinder, APEXes active. Never fails.
c=$1 d=$2; mkdir -p "$d"
APATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin
x() { timeout "${T:-60}" docker exec -e PATH=$APATH "$c" /system/bin/sh -c "$1" 2>&1; }
x getprop > "$d/getprop.txt"
x 'ps -A -o PID,PPID,USER,STAT,NAME' > "$d/ps.txt"
x 'service list' > "$d/service-list.txt"
x 'lshal --types=b,c,l -i --neat 2>&1 || lshal' > "$d/lshal.txt"
x 'cat /apex/apex-info-list.xml' > "$d/apex-info-list.txt"
x 'ls /apex' > "$d/apex-ls.txt"
x mount > "$d/mount.txt"
T=120 x 'logcat -d -b all' > "$d/logcat.txt"
{
  echo "service list: $(grep -cE '^[0-9]+\s' "$d/service-list.txt") services; first line: $(head -1 "$d/service-list.txt")"
  echo "lshal: $(grep -c '::' "$d/lshal.txt") entries; first line: $(head -1 "$d/lshal.txt")"
  echo "apex-info-list: $(grep -o '<apex-info ' "$d/apex-info-list.txt" | wc -l) entries, $(grep -o 'isActive="true"' "$d/apex-info-list.txt" | wc -l) active"
  for p in sys.boot_completed apexd.status init.svc.apexd init.svc.servicemanager init.svc.hwservicemanager \
           init.svc.vndservicemanager init.svc.vold init.svc.zygote init.svc.netbpfload init.svc.netd \
           init.svc.surfaceflinger init.svc.system_server; do
    echo "$p=$(grep -F "[$p]" "$d/getprop.txt" | sed 's/.*: \[\(.*\)\]/\1/')"
  done
  echo "services running: $(grep -c '\[init\.svc\.[^]]*\]: \[running\]' "$d/getprop.txt")"
} > "$d/checks.txt"
cat "$d/checks.txt"
