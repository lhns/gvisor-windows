#!/usr/bin/env bash
# ext4_unpriv.img for ext4_unpriv.c: a small ext4 with a world-readable and a
# 0600 root-owned file.
set -euo pipefail
OUT=$(realpath -m "$1"); mkdir -p "$OUT"
W=$(mktemp -d)
sudo bash -s "$W/tree" <<'SH'
set -euo pipefail
mkdir -p "$1/dir"
echo hello > "$1/dir/public"; chmod 0644 "$1/dir/public"
echo secret > "$1/dir/private"; chmod 0600 "$1/dir/private"
chown 0:0 "$1/dir/public" "$1/dir/private"
SH
truncate -s 4M "$W/ext4_unpriv.img"
sudo mkfs.ext4 -q -F -b 4096 -O '^has_journal,^resize_inode,^64bit,^flex_bg,^metadata_csum,^orphan_file,uninit_bg' \
  -E root_owner=0:0 -d "$W/tree" "$W/ext4_unpriv.img"
cp "$W/ext4_unpriv.img" "$OUT/"
sudo rm -rf "$W"
