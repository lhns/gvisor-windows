#!/bin/bash
# Media gates (ADR 0081, ADR 0083, milestone 5 display) for the running redroid container $1. Output dir $2;
# $3 is inside.sh's output dir (logcat.txt, am-start.txt). gates.txt: the GC ART chose and whether the boot
# image was accepted (0081), dma-buf heap and codec memory errors (0083), and a scrcpy recording over adb TCP
# with its size and frame count (display). Never fails.
c=$1 d=$2 in=$3; mkdir -p "$d"
L=$in/logcat.txt
{
  ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$c"); echo "ip=$ip"
  # Android 15 needs a current scrcpy (Ubuntu's 1.25 fails natively); the static build bundles adb.
  S=/tmp/scrcpy; [ -x $S/scrcpy ] || { mkdir -p $S; curl -sL https://github.com/Genymobile/scrcpy/releases/download/v3.1/scrcpy-linux-x86_64-v3.1.tar.gz | tar -xz -C $S --strip-components=1; }
  A=$S/adb; [ -x $A ] || A=$(command -v adb)
  timeout 20 $A connect "$ip:5555"; sleep 2; $A devices -l
  $S/scrcpy --version | head -1
  ADB=$A SDL_VIDEODRIVER=dummy timeout 40 $S/scrcpy -s "$ip:5555" --no-window --no-audio --no-control --record="$d/scrcpy.mp4" --time-limit=8 2>&1 | tail -25
  timeout 30 $A -s "$ip:5555" shell 'ls -la /dev/dma_heap 2>&1' > "$d/dma-heap-ls.txt" 2>&1
  timeout 60 $A -s "$ip:5555" logcat -d -b main,system,crash > "$d/logcat-after.txt" 2>&1
  timeout 10 $A disconnect >/dev/null 2>&1
} > "$d/display.txt" 2>&1
frames() {  # sample count of the first video track's stsz box (scrcpy writes a plain mp4)
  python3 - "$1" <<'EOF' 2>/dev/null || echo 0
import struct, sys
b = open(sys.argv[1], 'rb').read(); i = b.find(b'stsz')
print(struct.unpack('>I', b[i + 12:i + 16])[0] if i > 0 else 0)
EOF
}
n() { local r; r=$(grep -c -E "$1" "$2" 2>/dev/null); echo "${r:-0}"; }
{
  echo "gc: $(grep -o -m1 -E 'Using CollectorType[A-Za-z]+' "$L" 2>/dev/null || echo none) (CMC lines $(n 'CollectorTypeCMC' "$L"), CC lines $(n 'CollectorTypeCC\b' "$L"))"
  echo "boot image rejected: $(n 'read barrier state mismatch|Could not create image space|imageless|Failed to load boot image' "$L") lines"
  echo "uffd: $(n '[Uu]serfaultfd' "$L") lines; first: $(grep -m1 -i 'userfaultfd' "$L" 2>/dev/null | cut -c1-200)"
  echo "dmabufheaps errors: $(n 'DMABUFHEAPS' "$d/logcat-after.txt") ; NO_MEMORY: $(n 'NO_MEMORY' "$d/logcat-after.txt"); avc err 14: $(n 'fetch linear block err' "$d/logcat-after.txt")"
  echo "scrcpy mp4: $(stat -c %s "$d/scrcpy.mp4" 2>/dev/null || echo 0) bytes, $(frames "$d/scrcpy.mp4") frames"
  echo "am start: $(grep -m1 -E '^TotalTime' "$in/am-start.txt" 2>/dev/null)"
} > "$d/gates.txt"
cat "$d/gates.txt"
exit 0
