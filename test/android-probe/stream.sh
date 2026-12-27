#!/bin/bash
# While container $1 runs, keep one shell inside it printing the gate files every
# second (one exec, so nothing is lost to exec start-up when init reboots early);
# retried until the image's shell can run (after the bootstrap APEXes). Output: $2.
# Every 15th block also carries logcat: the whole crash buffer and the last 4000
# main/system lines (later blocks replace earlier ones, see split.py), so the
# evidence survives a restart loop or a dead logd.
c=$1 o=$2
APATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin
while docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null | grep -q true; do
  docker exec -e PATH=$APATH "$c" /system/bin/sh -c 'n=0; while :; do
    n=$((n+1))
    echo "@@@ block $(date +%s.%N)"
    echo "@@ getprop.txt"; getprop
    echo "@@ service-list.txt"; timeout 5 service list
    echo "@@ lshal.txt"; timeout 5 lshal --neat -i 2>&1
    echo "@@ apex-info-list.txt"; cat /apex/apex-info-list.xml 2>/dev/null
    if [ $((n % 15)) = 1 ]; then
      echo "@@ logcat-crash.txt"; timeout 10 logcat -d -b crash 2>&1
      echo "@@ logcat-tail.txt"; timeout 10 logcat -d -b main,system -t 4000 2>&1
    fi
    echo "@@@ end"; sleep 1
  done' >> "$o" 2>/dev/null
  sleep 0.3
done
