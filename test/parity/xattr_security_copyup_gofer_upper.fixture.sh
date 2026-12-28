#!/usr/bin/env bash
# For xattr_security_copyup_gofer_upper.c: /tmp/parity-sx2/lower, host files
# labelled as on an SELinux host (security.selinux everywhere), bound at /sx2.
set -euo pipefail
sudo bash -s /tmp/parity-sx2 <<'SH'
set -euo pipefail
R=$1; rm -rf "$R"; D=$R/lower; mkdir -p "$D/d"
printf data > "$D/f"; chmod 0644 "$D/f"
printf x > "$D/d/x"; printf y > "$D/d/y"
ln -s f "$D/l"
python3 -c '
import os, sys
D = sys.argv[1]
for p in ["", "d", "f", "d/x", "d/y", "l"]:
    q = os.path.join(D, p); f = p != "l"
    os.setxattr(q, "security.selinux", b"system_u:object_r:container_file_t:s0", follow_symlinks=f)
' "$D"
SH
