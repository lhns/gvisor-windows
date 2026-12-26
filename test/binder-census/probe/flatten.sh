#!/bin/bash
# Derive an image whose APEXes are unpacked directories, for the APEX decision:
# no loop devices, no ext4. Each /system/apex/*.apex payload (ext4) is copied
# to /system/apex-flat/<name>@<version>; a static busybox stub replaces apexd
# and bind-mounts them at /apex/<name>@<version> and /apex/<name>, writes
# apex-info-list.xml and sets apexd.status as apexd would. Run as root.
# usage: flatten.sh SRC_IMAGE DST_IMAGE
set -euo pipefail
src=$1 dst=$2 here=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d); R=$W/root; mkdir -p "$R" "$W/m"
c=$(docker create "$src" /init); docker export "$c" | tar --xattrs --xattrs-include="*" -x -C "$R"; docker rm "$c" >/dev/null
docker image inspect "$src" --format '{{json .Config}}' > "$W/config.json"
mkdir -p "$R/system/apex-flat"
xml=$R/system/apex-flat/apex-info-list.xml
echo '<?xml version="1.0" encoding="utf-8"?>' > "$xml"; echo '<apex-info-list>' >> "$xml"
n=0
for a in "$R"/system/apex/*.apex; do
  rm -rf "$W/z"; mkdir "$W/z"
  unzip -q -o "$a" apex_payload.img apex_manifest.pb -d "$W/z"
  read -r name ver < <(python3 "$here/manifest.py" "$W/z/apex_manifest.pb")
  d=$R/system/apex-flat/$name@$ver; mkdir -p "$d"
  mount -o loop,ro "$W/z/apex_payload.img" "$W/m"; cp -a "$W/m/." "$d/"; umount "$W/m"
  p=/system/apex/$(basename "$a")
  echo "    <apex-info moduleName=\"$name\" modulePath=\"$p\" preinstalledModulePath=\"$p\" versionCode=\"$ver\" versionName=\"\" isFactory=\"true\" isActive=\"true\" lastUpdateMillis=\"0\" provideSharedApexLibs=\"false\" />" >> "$xml"
  n=$((n + 1))
done
echo '</apex-info-list>' >> "$xml"
echo "unpacked $n APEXes, $(du -sh "$R/system/apex-flat" | cut -f1)"
cp /bin/busybox "$R/system/bin/bbstatic"; chmod 755 "$R/system/bin/bbstatic"
mv "$R/system/bin/apexd" "$R/system/bin/apexd.real"
install -m 755 "$here/apexd-stub.sh" "$R/system/bin/apexd"
# Same entrypoint and environment as the source image.
ep=$(python3 -c 'import json,sys; c=json.load(open(sys.argv[1])); print(json.dumps(c.get("Entrypoint") or c.get("Cmd")))' "$W/config.json")
envs=(); while IFS= read -r e; do envs+=(-c "ENV $e"); done < <(python3 -c 'import json,sys; [print(e) for e in (json.load(open(sys.argv[1])).get("Env") or [])]' "$W/config.json")
tar --xattrs --xattrs-include="*" -C "$R" -c . | docker import "${envs[@]}" -c "ENTRYPOINT $ep" - "$dst" >/dev/null
rm -rf "$W"
echo "built $dst (entrypoint $ep)"
