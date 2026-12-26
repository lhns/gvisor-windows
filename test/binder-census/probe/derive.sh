#!/bin/bash
# Derive the probe image from SRC on a real file tree (no docker build: the
# image's /product, /odm/etc ... are symlinks that COPY cannot write through).
#  - every variant: init services lose `critical` and `reboot_on_failure`, so a
#    failing service (servicemanager without binder, apexd without loop
#    devices) is recorded and init goes on to show later gaps;
#  - flat: each /system/apex/*.apex payload (ext4) is unpacked to
#    /system/apex-flat/<name>@<version>, and a static-busybox apexd stub binds
#    them at /apex and writes apex-info-list.xml (no loop devices, no ext4).
# Run as root. usage: derive.sh SRC DST loop|flat
set -euo pipefail
src=$1 dst=$2 mode=$3 here=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d); R=$W/root; mkdir -p "$R" "$W/m"
c=$(docker create "$src" /init); docker export "$c" | tar --xattrs --xattrs-include="*" -x -C "$R"; docker rm "$c" >/dev/null
docker image inspect "$src" --format '{{json .Config}}' > "$W/config.json"
# grep -r does not follow symlinks, so only real rc files are edited (absolute
# links would point into the host).
n=0
while IFS= read -r f; do
  sed -i -E '/^\s*(critical|reboot_on_failure)\b/d' "$f"; n=$((n + 1)); echo "decritical: ${f#"$R"}"
done < <(grep -rlE --include='*.rc' '^\s*(critical|reboot_on_failure)\b' "$R/system" "$R/vendor" 2>/dev/null || true)
echo "decritical: $n rc files"
if [ "$mode" = flat ]; then
  t0=$(date +%s)
  mkdir -p "$R/system/apex-flat"
  xml=$R/system/apex-flat/apex-info-list.xml
  echo '<?xml version="1.0" encoding="utf-8"?>' > "$xml"; echo '<apex-info-list>' >> "$xml"
  k=0
  for a in "$R"/system/apex/*.apex; do
    rm -rf "$W/z"; mkdir "$W/z"
    unzip -q -o "$a" apex_payload.img apex_manifest.pb -d "$W/z"
    read -r name ver < <(python3 "$here/manifest.py" "$W/z/apex_manifest.pb")
    d=$R/system/apex-flat/$name@$ver; mkdir -p "$d"
    echo "features $name: $(dumpe2fs -h "$W/z/apex_payload.img" 2>/dev/null | sed -n 's/^Filesystem features: *//p') size=$(stat -c %s "$W/z/apex_payload.img")"
    mount -o loop,ro "$W/z/apex_payload.img" "$W/m"; cp -a "$W/m/." "$d/"; umount "$W/m"
    p=/system/apex/$(basename "$a")
    echo "    <apex-info moduleName=\"$name\" modulePath=\"$p\" preinstalledModulePath=\"$p\" versionCode=\"$ver\" versionName=\"\" isFactory=\"true\" isActive=\"true\" lastUpdateMillis=\"0\" provideSharedApexLibs=\"false\" />" >> "$xml"
    k=$((k + 1))
  done
  echo '</apex-info-list>' >> "$xml"
  cp /bin/busybox "$R/system/bin/busybox"; chmod 755 "$R/system/bin/busybox"  # applets dispatch on argv0, so the name matters
  mv "$R/system/bin/apexd" "$R/system/bin/apexd.real"
  install -m 755 "$here/apexd-stub.sh" "$R/system/bin/apexd"
  echo "flat: unpacked $k APEXes, $(du -sh "$R/system/apex-flat" | cut -f1), $(( $(date +%s) - t0 )) s"
fi
ep=$(python3 -c 'import json,sys; c=json.load(open(sys.argv[1])); print(json.dumps(c.get("Entrypoint") or c.get("Cmd")))' "$W/config.json")
envs=(); while IFS= read -r e; do envs+=(-c "ENV $e"); done < <(python3 -c 'import json,sys; [print(e) for e in (json.load(open(sys.argv[1])).get("Env") or [])]' "$W/config.json")
tar --xattrs --xattrs-include="*" -C "$R" -c . | docker import "${envs[@]}" -c "ENTRYPOINT $ep" - "$dst" >/dev/null
rm -rf "$W"
docker image inspect "$dst" --format "built $dst {{.Size}} bytes, entrypoint {{json .Config.Entrypoint}}"
