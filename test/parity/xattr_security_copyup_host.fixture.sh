#!/usr/bin/env bash
# Host files labelled as on an SELinux host (security.selinux on every file),
# for xattr_security_copyup_host.c: OUTDIR/sx (read through /t) and
# /tmp/parity-sx (a writable bind mount). Root may set any security.* name on
# ext4 when no LSM claims it.
set -euo pipefail
OUT=$(realpath -m "$1")
for D in "$OUT/sx" /tmp/parity-sx; do
  sudo bash -s "$D" <<'SH'
set -euo pipefail
D=$1; rm -rf "$D"; mkdir -p "$D/d"
printf data > "$D/f"; chmod 0644 "$D/f"
printf ro > "$D/ro"; chmod 0444 "$D/ro"
printf u > "$D/u"; chown 1000:1000 "$D/u"; chmod 0600 "$D/u"
printf x > "$D/d/x"
ln -s f "$D/l"
for p in "$D" "$D/d" "$D/f" "$D/ro" "$D/u" "$D/d/x"; do
  setfattr -n security.selinux -v '"system_u:object_r:container_file_t:s0"' "$p"
done
setfattr -h -n security.selinux -v '"system_u:object_r:container_file_t:s0"' "$D/l"
getfattr -d -m - -h "$D/f" "$D/l" "$D/ro"
SH
done
