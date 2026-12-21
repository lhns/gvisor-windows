#!/bin/sh
# Checks the vDSO build, from the repository root in ubuntu:22.04 (the
# windows-sentry-guests workflow, job vdso):
#  1. the recipe: vdso/build.sh on upstream's unchanged sources reproduces
#     upstream's binary (the toolchain still matches);
#  2. the committed pkg/sentry/loader/vdsodata/vdso_amd64.so is the build of
#     vdso/;
#  3. that build passes check_vdso.py and test/vdsotest.c (a parameter page held
#     odd: every reader falls back to the system call).
# Leaves the builds, listings and the test program in out/vdso/.
set -eu
# The upstream commit vdso/ comes from, and the go-branch commit whose binary
# was built from it (the base of gvisor-windows' upstream merge).
upstream=b5452935c8a38207c61fd873894b6adc973bf41e
upstream_go=c37b92619e09bd01ba1aad09d063ec06786d3e06
apt-get update -qq
apt-get install -y -qq g++ binutils python3 curl ca-certificates >/dev/null
g++ --version | head -1
dpkg-query -W g++-11 binutils
root=$PWD
o=$root/out/vdso
mkdir -p "$o"
shipped=pkg/sentry/loader/vdsodata/vdso_amd64.so
rc=0

# listing FILE NAME: its code and ELF layout in $o/NAME.dis and $o/NAME.elf.
listing() {
  objdump -d "$1" | tail -n +3 >"$o/$2.dis"
  readelf -hSlW --dyn-syms -V "$1" | grep -v 'Build ID' >"$o/$2.elf"
}

# ids IN OUT: IN with its build id and .comment (the compiler package's version)
# zeroed. Ubuntu's g++ 11.4.0 package moves (upstream's binary says
# 1ubuntu1~22.04.3); its code does not.
ids() {
  python3 - "$1" "$2" <<'PY'
import struct, sys
d = bytearray(open(sys.argv[1], 'rb').read())
shoff, = struct.unpack_from('<Q', d, 0x28)
shentsize, shnum, shstrndx = struct.unpack_from('<HHH', d, 0x3a)
def sh(i):
    return struct.unpack_from('<IIQQQQ', d, shoff + i * shentsize)
stroff = sh(shstrndx)[4]
for i in range(shnum):
    name, _, _, _, off, size = sh(i)
    n = d[stroff + name:d.index(0, stroff + name)].decode()
    if n == '.comment':
        d[off:off + size] = bytes(size)
    elif n == '.note.gnu.build-id':
        d[off + 16:off + size] = bytes(size - 16)  # the note's descriptor
open(sys.argv[2], 'wb').write(d)
PY
}

# compare BUILT REF WHAT: the same bytes but for the build id and the compiler
# package's version, else the differences in code and layout.
compare() {
  listing "$1" built
  listing "$2" ref
  if cmp -s "$1" "$2"; then
    echo "vdso: $3: identical"
    return 0
  fi
  ids "$1" "$o/built.ids"
  ids "$2" "$o/ref.ids"
  if cmp "$o/built.ids" "$o/ref.ids"; then
    echo "vdso: $3: identical but for the build id and the compiler package's version"
    return 0
  fi
  echo "::error::vdso: $3: the files differ"
  diff "$o/ref.dis" "$o/built.dis" && echo "vdso: $3: same code"
  diff "$o/ref.elf" "$o/built.elf" && echo "vdso: $3: same ELF layout and symbols"
  return 1
}

# 1. The recipe on upstream's sources.
up=$(mktemp -d)
mkdir "$up/vdso"
for f in barrier.h compiler.h cycle_clock.h seqlock.h syscalls.h vdso.cc vdso_amd64.lds vdso_time.cc vdso_time.h; do
  curl -fsSL -o "$up/vdso/$f" "https://raw.githubusercontent.com/google/gvisor/$upstream/vdso/$f"
done
curl -fsSL -o "$o/upstream.so" "https://raw.githubusercontent.com/google/gvisor/$upstream_go/pkg/sentry/loader/vdsodata/vdso_amd64.so"
(cd "$up" && sh "$root/vdso/build.sh" "$o/upstream-rebuilt.so")
if ! compare "$o/upstream-rebuilt.so" "$o/upstream.so" "upstream's sources against upstream's binary"; then
  rc=1
  # Which flags change the code (diagnosis of a toolchain difference).
  for v in -fomit-frame-pointer -frandom-seed=vdso.o -O3; do
    (cd "$up" && sh "$root/vdso/build.sh" "$o/variant.so" "$v")
    objdump -d "$o/variant.so" | tail -n +3 >"$o/variant.dis"
    if cmp -s "$o/variant.so" "$o/upstream.so"; then echo "vdso: variant $v: identical"
    elif cmp -s "$o/variant.dis" "$o/ref.dis"; then echo "vdso: variant $v: same code"
    else echo "vdso: variant $v: $(diff "$o/variant.dis" "$o/ref.dis" | grep -c '^[<>]') lines of code differ"; fi
  done
fi
listing "$o/upstream.so" upstream

# 2. The committed binary is the build of vdso/.
sh vdso/build.sh "$o/vdso_amd64.so"
listing "$o/vdso_amd64.so" vdso_amd64
compare "$o/vdso_amd64.so" $shipped "the committed binary against the build of vdso/ (the built file is in the artifact vdso)" || rc=1

# 3. The build's layout and its readers.
python3 vdso/check_vdso.py --check-data --vdso="$o/vdso_amd64.so" || rc=1
gcc -O2 -pthread -o "$o/vdsotest" vdso/test/vdsotest.c
"$o/vdsotest" "$o/vdso_amd64.so" || rc=1
if ! cmp -s "$o/vdso_amd64.so" $shipped; then
  echo "vdso: the committed binary against the same page (informational):"
  "$o/vdsotest" $shipped || true
fi
exit $rc
