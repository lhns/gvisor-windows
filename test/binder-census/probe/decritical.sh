#!/bin/bash
# Derive an image whose init services are neither `critical` nor
# `reboot_on_failure`, so one failing service (servicemanager without binder,
# apexd without loop devices) is recorded instead of ending init, and the probe
# sees every later failure. Run as root. usage: decritical.sh SRC DST
set -euo pipefail
src=$1 dst=$2; W=$(mktemp -d)
c=$(docker create "$src" /init)
for d in /system/etc/init /vendor/etc/init /system_ext/etc/init /product/etc/init; do
  mkdir -p "$W/root$(dirname "$d")"
  docker cp "$c:$d" "$W/root$(dirname "$d")/" 2>/dev/null || true
done
docker rm "$c" >/dev/null
n=0
while IFS= read -r f; do
  sed -i -E '/^\s*(critical|reboot_on_failure)\b/d' "$f"; n=$((n + 1))
  echo "decritical: ${f#"$W"/root}"
done < <(grep -rlE '^\s*(critical|reboot_on_failure)\b' "$W/root" || true)
echo "edited $n rc files"
printf 'FROM %s\nCOPY root/ /\n' "$src" > "$W/Dockerfile"
docker build -q -t "$dst" "$W" >/dev/null
rm -rf "$W"
echo "built $dst"
