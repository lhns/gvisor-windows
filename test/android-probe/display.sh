#!/bin/bash
# Milestone 5 display step: reach the running redroid container $1 from the host over adb (TCP 5555) and try
# scrcpy (video via the device's MediaCodec encoder) and VNC (port 5900). Output dir: $2. Never fails.
c=$1 d=$2; mkdir -p "$d"
{
  ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$c"); echo "ip=$ip"
  command -v adb >/dev/null || { sudo apt-get update -qq; sudo apt-get install -y -qq adb scrcpy 2>&1 | tail -3; }
  timeout 20 adb connect "$ip:5555"; sleep 2; adb devices -l
  timeout 30 adb -s "$ip:5555" exec-out screencap -p > "$d/adb-screencap.png"; echo "adb screencap bytes: $(stat -c %s "$d/adb-screencap.png")"
  scrcpy --version | head -1
  SDL_VIDEODRIVER=dummy timeout 25 scrcpy -s "$ip:5555" --no-playback --no-audio --record="$d/scrcpy.mp4" --time-limit=8 2>&1 \
    || SDL_VIDEODRIVER=dummy timeout 25 scrcpy -s "$ip:5555" --no-display --record="$d/scrcpy.mp4" 2>&1
  echo "scrcpy mp4 bytes: $(stat -c %s "$d/scrcpy.mp4" 2>/dev/null)"
  timeout 5 bash -c "exec 3<>/dev/tcp/$ip/5900 && head -c 12 <&3" && echo " <- VNC banner" || echo "VNC 5900: no answer"
  adb disconnect >/dev/null 2>&1
} > "$d/display.txt" 2>&1
exit 0
