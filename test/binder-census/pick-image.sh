#!/bin/bash
# Pick the newest redroid 64-bit image whose libcutils does not insist on the
# Android-kernel-only ashmem ioctls on memfd (Android 16 does: without them,
# or /dev/ashmem, its gralloc cannot allocate on a mainline kernel).
for img in "$@"; do
  docker pull -q "$img" >/dev/null || continue
  c=$(docker create "$img" /init)
  docker cp "$c:/system/lib64/libcutils.so" /tmp/libcutils.so >/dev/null 2>&1
  docker rm "$c" >/dev/null
  n=$(grep -c 'ashmem-memfd compat' /tmp/libcutils.so 2>/dev/null)
  echo "$img ashmem-memfd-compat-check=$n" >&2
  if [ "$n" = 0 ]; then echo "$img"; exit 0; fi
done
echo "none passed; using the last" >&2
echo "${@: -1}"
