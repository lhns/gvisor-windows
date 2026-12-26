#!/bin/bash
# Derive an image whose init services are neither `critical` nor
# `reboot_on_failure`, so one failing service (servicemanager without binder,
# apexd without loop devices) is recorded instead of ending init, and the probe
# sees every later failure. Run as root. usage: decritical.sh SRC DST
set -euo pipefail
src=$1 dst=$2; W=$(mktemp -d)
c=$(docker create "$src" /init)
# /vendor, /product, /system_ext may be symlinks into /system: resolve them,
# since COPY cannot write through a symlink.
real() {
  local top=${1#/}; top=${top%%/*} rest=${1#/*/} l
  l=$(docker cp "$c:/$top" - 2>/dev/null | tar -tv 2>/dev/null | head -1)
  case "$l" in l*) t=${l##* -> }; t=${t#/}; echo "/$t/$rest" ;; *) echo "$1" ;; esac
}
for d in /system/etc/init /vendor/etc/init /system_ext/etc/init /product/etc/init /odm/etc/init; do
  r=$(real "$d"); mkdir -p "$W/root$(dirname "$r")"
  docker cp "$c:$r" "$W/root$(dirname "$r")/" 2>/dev/null && echo "copied $d as $r" || true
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
