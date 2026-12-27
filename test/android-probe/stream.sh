#!/bin/bash
# While container $1 runs, keep one shell inside it printing the gate files every
# second (one exec, so nothing is lost to exec start-up when init reboots early);
# retried until the image's shell can run (after the bootstrap APEXes). Output: $2.
c=$1 o=$2
APATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin
while docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null | grep -q true; do
  docker exec -e PATH=$APATH "$c" /system/bin/sh -c 'while :; do
    echo "@@@ block $(date +%s.%N)"
    echo "@@ getprop.txt"; getprop
    echo "@@ service-list.txt"; timeout 5 service list
    echo "@@ lshal.txt"; timeout 5 lshal --neat -i 2>&1
    echo "@@ apex-info-list.txt"; cat /apex/apex-info-list.xml 2>/dev/null
    echo "@@@ end"; sleep 1
  done' >> "$o" 2>/dev/null
  sleep 0.3
done
