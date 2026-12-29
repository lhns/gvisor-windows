#!/bin/bash
# One round: boot redroid with the ASAN bluetooth HAL replaced by an aborting binary (btcrash) or not (normal).
# usage: btcrash.sh ARM ROUND OUTDIR   (env: IMG RDARGS APATH, /tmp/abort static binary). Never fails.
arm=$1 round=$2 L=$3/$1-$2; mkdir -p "$L"
HAL=/vendor/bin/hw/android.hardware.bluetooth@1.1-service.sim
EXTRA=""; [ "$arm" = btcrash ] && EXTRA="-v /tmp/abort:$HAL:ro"
dx() { timeout "${2:-60}" docker exec -e PATH=$APATH rd /system/bin/sh -c "$1" 2>&1; }
docker rm -f rd >/dev/null 2>&1
sysctl -qw kernel.printk_devkmsg=on; dmesg -C; sh -c "dmesg -w > $L/dmesg.txt" & DM=$!
t0=$(date +%s.%N)
docker run -d --name rd --privileged $EXTRA "$IMG" $RDARGS >/dev/null
end=timeout5min
for i in $(seq 1 300); do
  [ "$(docker exec -e PATH=$APATH rd /system/bin/getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ] && { end=BOOTED; break; }
  docker inspect -f '{{.State.Running}}' rd | grep -q true || { end="container exited"; break; }
  sleep 1
done
echo "end=$end boot_s=$(echo "$(date +%s.%N) - $t0" | bc)" > "$L/state.txt"
sleep 20
{
 echo "hal file: $(dx "ls -l $HAL")"
 for p in sys.boot_completed sys.init.updatable_crashing init.svc.vendor.bluetooth-1-1 init.svc.apexd apexd.status; do echo "$p=[$(dx "getprop $p" | tr -d '\r')]"; done
 echo "--- am start"; dx 'am start -W -n com.android.settings/.Settings' 180 | grep -E 'Status|TotalTime|Error'
 sleep 5
 echo "--- top resumed"; dx 'dumpsys activity activities' | grep -m2 -E 'topResumedActivity|ResumedActivity:'
 echo "--- screencap bytes: $(timeout 60 docker exec -e PATH=$APATH rd /system/bin/sh -c 'screencap -p' 2>/dev/null | wc -c)"
 echo "--- service check bluetooth_manager"; dx 'service check bluetooth_manager'
 echo "--- dumpsys bluetooth_manager | head"; dx 'dumpsys bluetooth_manager | head -20'
} > "$L/gates.txt"
dx 'logcat -d -b all' 120 > "$L/logcat.txt"
kill $DM 2>/dev/null
{ echo "-- logcat/dmesg: reboot|updatable|rollback|bluetooth-1-1|apexd lines (head)"; grep -i -E 'reboot|updatable|rollback' "$L/logcat.txt" | head -20; grep -i -E 'reboot|updatable|rollback|bluetooth-1-1' "$L/dmesg.txt" | head -30; } > "$L/reboot-grep.txt"
echo "reboot lines: logcat=$(grep -ci 'reboot' "$L/logcat.txt") dmesg=$(grep -ci 'reboot' "$L/dmesg.txt") exits-4-times=$(grep -ci 'exited 4 times' "$L/dmesg.txt")" >> "$L/reboot-grep.txt"
gzip -f "$L/logcat.txt" "$L/dmesg.txt"
docker rm -f rd >/dev/null 2>&1
exit 0
