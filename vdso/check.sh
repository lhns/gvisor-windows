#!/bin/sh
# Rebuilds the vDSO from vdso/ and checks that the committed binary is that
# build, byte for byte; checks its layout (check_vdso.py) and runs it against a
# parameter page (test/vdsotest.c). Run from the repository root in ubuntu:22.04
# (the windows-sentry-guests workflow, job vdso). Leaves the build and listings
# in out/vdso/.
set -eu
apt-get update -qq
apt-get install -y -qq g++ binutils python3 >/dev/null
g++ --version | head -1
dpkg-query -W g++-11 binutils
o=out/vdso
mkdir -p $o
shipped=pkg/sentry/loader/vdsodata/vdso_amd64.so
sh vdso/build.sh $o/vdso_amd64.so
python3 vdso/check_vdso.py --check-data --vdso=$o/vdso_amd64.so
for f in $o/vdso_amd64.so $shipped; do
  n=$(basename "$(dirname "$f")")
  objdump -d "$f" | tail -n +3 >$o/$n.dis
  readelf -hSlW --dyn-syms -V "$f" | grep -v 'Build ID' >$o/$n.elf
done
rc=0
if cmp $o/vdso_amd64.so $shipped; then
  echo "vdso: the committed binary is the build of vdso/"
else
  echo "::error::the committed $shipped is not the build of vdso/ (rebuild: the built file is in the artifact vdso)"
  diff $o/vdsodata.dis $o/vdso.dis && echo "vdso: same code"
  diff $o/vdsodata.elf $o/vdso.elf && echo "vdso: same ELF layout and symbols"
  # Which flags change the code (diagnosis of a toolchain difference).
  for v in -fomit-frame-pointer -frandom-seed=vdso.o -O3 -fcf-protection=none; do
    sh vdso/build.sh $o/variant.so "$v"
    objdump -d $o/variant.so | tail -n +3 >$o/variant.dis
    if cmp -s $o/variant.so $shipped; then echo "vdso: variant $v: identical to the committed binary"
    elif cmp -s $o/variant.dis $o/vdsodata.dis; then echo "vdso: variant $v: same code as the committed binary"
    else echo "vdso: variant $v: $(diff $o/variant.dis $o/vdsodata.dis | grep -c '^[<>]') lines of code differ"; fi
  done
  rc=1
fi
gcc -O2 -pthread -o $o/vdsotest vdso/test/vdsotest.c
$o/vdsotest $o/vdso_amd64.so || rc=1
if ! cmp -s $o/vdso_amd64.so $shipped; then
  echo "vdso: the committed binary against the same page (informational):"
  $o/vdsotest $shipped || true
fi
exit $rc
