#!/bin/bash
# One round of the JIT A/B probe: boot a fresh redroid, time app starts.
# usage: jitab.sh ARM(jit|nojit) ROUND OUTDIR   (env: IMG RDARGS APATH)
# Appends "arm round metric value" lines to OUTDIR/results.txt. Never fails.
arm=$1 round=$2 out=$3; mkdir -p "$out"; r="$out/results.txt"; L="$out/$arm-$round"; mkdir -p "$L"
# nojit: the prop file that defines dalvik.vm.usejit, edited, bind-mounted read-only (NOJIT_PROP=host:container)
EXTRA=""; [ "$arm" = nojit ] && EXTRA="-v $NOJIT_PROP:ro"
dx() { timeout "${2:-60}" docker exec -e PATH=$APATH rd /system/bin/sh -c "$1" 2>&1; }
res() { echo "$arm $round $1 $2" >> "$r"; }
docker rm -f rd >/dev/null 2>&1
t0=$(date +%s.%N)
docker run -d --name rd --privileged $EXTRA "$IMG" $RDARGS >/dev/null
booted=""
for i in $(seq 1 300); do
  [ "$(docker exec -e PATH=$APATH rd /system/bin/getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ] && { booted=1; break; }
  docker inspect -f '{{.State.Running}}' rd | grep -q true || break
  sleep 1
done
t1=$(date +%s.%N)
[ -n "$booted" ] && res boot_s "$(echo "$t1 - $t0" | bc)" || { res boot_s FAIL; docker logs rd > "$L/docker-logs.txt" 2>&1; exit 0; }
sleep 20   # settle: same for both arms
dx 'getprop dalvik.vm.usejit; getprop dalvik.vm.usejitprofiles; getprop dalvik.vm.dex2oat-filter; getprop dalvik.vm.usejit | cat' > /dev/null
{ for p in dalvik.vm.usejit dalvik.vm.usejitprofiles; do echo "$p=[$(dx "getprop $p" | tr -d '\r')]"; done; } > "$L/props.txt"
dx 'getprop | grep -i -E "jit|dex2oat|compiler-filter"' > "$L/props-all.txt"
am() {  # am METRICPREFIX COMPONENT
  local o; o=$(dx "am start -W -n $2" 180); echo "$o" > "$L/am-$1.txt"
  res "$1.TotalTime" "$(echo "$o" | grep -m1 TotalTime | sed 's/[^0-9]//g')"
  res "$1.WaitTime" "$(echo "$o" | grep -m1 WaitTime | sed 's/[^0-9]//g')"
}
S=com.android.settings/.Settings
am settings_cold $S; sleep 3
dx 'am force-stop com.android.settings'; sleep 3
am settings_cold2 $S; sleep 3
dx 'input keyevent KEYCODE_HOME'; sleep 3
am settings_warm $S; sleep 3
# the image's apps, with and without oat dirs (first round of each arm only)
if [ "$round" = 1 ]; then
  dx 'for d in /system/app/* /system/priv-app/* /product/app/* /product/priv-app/* /system_ext/app/* /system_ext/priv-app/*; do [ -d $d ] && { if [ -d $d/oat ]; then echo "oat    $d"; else echo "no-oat $d"; fi; }; done' > "$L/apps-oat.txt"
fi
# second app: first launcher activity (not Settings) whose apk dir has no oat; else first one
comps=$(dx 'cmd package query-activities --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER' | tr -d '\r' | grep -o '[A-Za-z0-9_.]*/[A-Za-z0-9_.$]*' | grep -v '^com.android.settings/' | sort -u)
echo "$comps" > "$L/launchers.txt"
pick="" ; fb=""
for c in $comps; do
  pkg=${c%%/*}; p=$(dx "pm path $pkg | head -1 | cut -d: -f2" | tr -d '\r'); d=${p%/*}
  has=$(dx "[ -d $d/oat ] && echo oat || echo no-oat" | tr -d '\r'); echo "$c $d $has" >> "$L/launchers-oat.txt"
  [ -z "$fb" ] && fb=$c
  [ "$has" = no-oat ] && [ -z "$pick" ] && pick=$c
done
[ -z "$pick" ] && pick=$fb
echo "app2=$pick (no-oat pick: $([ "$pick" != "$fb" ] || grep -q "^$pick .* no-oat" "$L/launchers-oat.txt" 2>/dev/null && echo yes || echo no))" > "$L/app2.txt"
if [ -n "$pick" ]; then
  am app2_cold "$pick"; sleep 3
  dx 'input keyevent KEYCODE_HOME'; sleep 3
  am app2_warm "$pick"; sleep 3
  res app2_name "$pick"
fi
if [ "$round" = 1 ]; then
  dx 'cat /apex/com.android.art/lib64/libart.so' 120 >/dev/null 2>&1  # warm
  docker exec -e PATH=$APATH rd /system/bin/cat /apex/com.android.art/lib64/libart.so > "$out/libart-$arm.so" 2>/dev/null
  echo "${pick%%/*}" > "$out/app2pkg"
  python3 "$(dirname "$0")/maps.py" "$arm" "$out/maps-$arm.txt" "${pick%%/*}" com.android.settings > "$L/maps.log" 2>&1
fi
docker logs rd > "$L/docker-logs.txt" 2>&1
docker rm -f rd >/dev/null 2>&1
exit 0
