#!/usr/bin/env bash
# check.sh OUTDIR: the census loader's outputs (4.19.0.txt, 6.6.0.txt, native.txt)
# against ADR 0079: 42 programs selected at 4.19.0, of which 32 load, the 9
# uprobes fail with EBADF (their ringbuf maps need 5.8, so the loader skips the
# maps and the relocation is fd -1) and fuse/media has no type; 63 selected at
# 6.6.0 and at the runner's own version, of which 61 load, the uprobe fails with
# EACCES and fuse/media has no type.
set -u
D=$1; bad=0
n() { grep -c -E "$2" "$D/$1.txt"; }
want() { # want LABEL GOT EXPECTED
  if [ "$2" = "$3" ]; then echo "ok   $1 = $2"; else echo "FAIL $1 = $2, want $3"; bad=1; fi
}
set_re='^prog .* verdict=(ok|fail|notype) '
for v in 4.19.0 6.6.0 native; do
  echo "== $v: $(tail -1 "$D/$v.txt")"
  want "$v programs selected" "$(n $v "$set_re")" "$([ $v = 4.19.0 ] && echo 42 || echo 63)"
  want "$v critical objects failed" "$(n $v '^obj .* fail-critical$')" 0
done
want "4.19.0 programs loaded" "$(n 4.19.0 '^prog .* verdict=ok ')" 32
want "4.19.0 programs failed with EBADF" "$(n 4.19.0 '^prog .* verdict=fail errno=EBADF$')" 9
want "4.19.0 programs failed" "$(n 4.19.0 '^prog .* verdict=fail ')" 9
want "4.19.0 programs without a type (fuse/media)" "$(n 4.19.0 '^prog .*fuse/media .* verdict=notype ')" 1
for v in 6.6.0 native; do
  want "$v programs loaded" "$(n $v '^prog .* verdict=ok ')" 61
  want "$v uprobe rejected with EACCES" "$(n $v '^prog .*uprobe/update_device_idle_temp_allowlist .* verdict=fail errno=EACCES$')" 1
  want "$v programs failed" "$(n $v '^prog .* verdict=fail ')" 1
  want "$v programs without a type (fuse/media)" "$(n $v '^prog .*fuse/media .* verdict=notype ')" 1
  want "$v maps failed" "$(n $v '^map .* verdict=(fail|mismatch) ')" 0
done
want "native maps selected" "$(n native '^map .* verdict=(ok|reuse|fail|mismatch) ')" 62
# the runner reports 7.x: its selection is the 6.6.0 one (ADR 0079: identical from 5.15 up)
if diff <(grep -v '^summary' "$D/6.6.0.txt") <(grep -v '^summary' "$D/native.txt") >"$D/6.6.0-vs-native.diff"; then
  echo "ok   6.6.0 and native outputs identical"
else
  echo "FAIL 6.6.0 and native outputs differ:"; cat "$D/6.6.0-vs-native.diff"; bad=1
fi
exit $bad
