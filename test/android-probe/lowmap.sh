#!/bin/bash
# One round: boot redroid natively (arm cmc = as shipped, cc = build.prop forcing CC), start apps,
# dump every mapping below 2 GiB of every container process. usage: lowmap.sh ARM ROUND OUTDIR
arm=$1 round=$2 out=$3; L="$out/$arm-$round"; mkdir -p "$L"
EXTRA=""; [ "$arm" = cc ] && EXTRA="-v /tmp/cc.prop:/system/build.prop:ro"
dx() { timeout "${2:-60}" docker exec -e PATH=$APATH rd /system/bin/sh -c "$1" 2>&1; }
docker rm -f rd >/dev/null 2>&1
docker run -d --name rd --privileged $EXTRA "$IMG" $RDARGS >/dev/null
booted=""
for i in $(seq 1 300); do
  [ "$(docker exec -e PATH=$APATH rd /system/bin/getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ] && { booted=1; break; }
  docker inspect -f '{{.State.Running}}' rd | grep -q true || break
  sleep 1
done
[ -n "$booted" ] || { echo "$arm $round: no boot"; docker logs rd > "$L/docker-logs.txt" 2>&1; echo "boot failed" > "$L/FAILED"; docker rm -f rd >/dev/null; exit 0; }
sleep 20
dx 'am start -W -n com.android.settings/.Settings' 180 > "$L/am-settings.txt"; sleep 3
dx 'input keyevent KEYCODE_HOME'; sleep 2
pick=$(dx 'cmd package query-activities --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER' | tr -d '\r' | grep -o '[A-Za-z0-9_.]*/[A-Za-z0-9_.$]*' | grep -v '^com.android.settings/' | sort -u | head -1)
echo "app2=$pick" > "$L/app2.txt"
[ -n "$pick" ] && { dx "am start -W -n $pick" 180 > "$L/am-app2.txt"; sleep 3; }
{ for p in dalvik.vm.gctype dalvik.vm.backgroundgctype ro.dalvik.vm.enable_uffd_gc persist.device_config.runtime_native_boot.enable_uffd_gc_2 dalvik.vm.usejit; do echo "$p=[$(dx "getprop $p" | tr -d '\r')]"; done; } > "$L/props.txt"
dx 'getprop | grep -i -E "uffd|gctype|gc_"' > "$L/props-all.txt"
dx 'logcat -d' 120 | grep -i -E 'uffd|userfaultfd|mark.?compact|concurrent copying|CollectorType|gc type|MarkCompact|region space|Using .* collector|ART.*GC' | head -60 > "$L/logcat-gc.txt"
python3 "$(dirname "$0")/lowmap.py" collect "$arm" "$round" "$L" 2>&1 | tail -5
docker logs rd > "$L/docker-logs.txt" 2>&1
docker rm -f rd >/dev/null 2>&1
exit 0
