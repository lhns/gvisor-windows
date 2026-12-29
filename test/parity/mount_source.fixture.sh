#!/usr/bin/env bash
# mount_source.c mounts ext4_loop_mount's image: build it unless that case already did.
set -euo pipefail
[ -f "$1/ext4.img" ] || bash "$(dirname "$0")/ext4_loop_mount.fixture.sh" "$1"
