#!/bin/bash
# Load the host's binder driver and mount binderfs at /dev/binderfs (run as root).
# Prints what the runner kernel offers; never fails the job.
set -x
uname -a
grep -E 'BINDER|ASHMEM' "/boot/config-$(uname -r)" || true
lsmod | grep -i -E 'binder|ashmem' || true
if ! grep -qw binder /proc/filesystems; then
  modprobe binder_linux devices=binder,hwbinder,vndbinder ||
    { apt-get install -y -qq "linux-modules-extra-$(uname -r)" && modprobe binder_linux devices=binder,hwbinder,vndbinder; }
fi
modinfo binder_linux 2>/dev/null | head -8
grep -w binder /proc/filesystems || { echo "NO BINDERFS ON THIS KERNEL"; exit 0; }
mkdir -p /dev/binderfs
mountpoint -q /dev/binderfs || mount -t binder -o stats=global binder /dev/binderfs
for d in binder hwbinder vndbinder; do
  [ -e /dev/binderfs/$d ] || python3 - "$d" <<'PY'
import fcntl, os, struct, sys
# BINDER_CTL_ADD = _IOWR('b', 1, struct binderfs_device{char name[256]; u32 major, minor;})
req = (3 << 30) | (264 << 16) | (ord('b') << 8) | 1
buf = bytearray(sys.argv[1].encode().ljust(256, b'\0') + b'\0' * 8)
fd = os.open('/dev/binderfs/binder-control', os.O_RDWR)
fcntl.ioctl(fd, req, buf)
PY
  [ -e /dev/$d ] || ln -s /dev/binderfs/$d /dev/$d
done
chmod 666 /dev/binderfs/binder /dev/binderfs/hwbinder /dev/binderfs/vndbinder || true
ls -la /dev/binderfs /dev/binderfs/features 2>/dev/null; grep . /dev/binderfs/features/* 2>/dev/null
ls /sys/kernel/debug/binder 2>/dev/null || true
exit 0
