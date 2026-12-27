#!/usr/bin/env bash
# Builds what the corpus needs from the kernel tree at $KREF (default: the
# commit ADR 0080 pins).
#   usage: bash build.sh <workdir> tree    sparse tree, libbpf, bpftool (bootstrap)
#          bash build.sh <workdir> progs   the listed progs/*.c (as the selftests
#                                          Makefile does) and the two dumpers;
#                                          needs <workdir>/kernel/vmlinux.h,
#                                          made by kernel.sh from the judge kernel
# Outputs in <workdir>: linux/ (tree), objs/*.o, build-failures.txt,
# dump_progs, dump_raw, kernel-commit, clang-version.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mkdir -p "$1" && cd "$1" && pwd)
KREF=${KREF:-a79543c10b2022bbe6bc557a4c2f945f3b959e9e}
PHASE=${2:?phase: tree or progs}
LIST=$HERE/../../pkg/ebpf/verifier/testdata/selftests.txt
K=$W/linux
SEL=$K/tools/testing/selftests/bpf
S=$W/scratch B=$W/build
mkdir -p "$S/include" "$B/libbpf" "$B/bpftool" "$W/objs"

if [ "$PHASE" = tree ]; then
echo "::group::tools"
sudo apt-get update -q
CLANG=""
for v in 20 19 18; do
  if apt-cache show "clang-$v" >/dev/null 2>&1; then
    sudo apt-get install -y -q "clang-$v" "llvm-$v" && CLANG=clang-$v && break
  fi
done
[ -n "$CLANG" ] || { echo "no clang"; exit 1; }
sudo apt-get install -y -q libelf-dev zlib1g-dev libcap-dev pkg-config python3 make gcc
$CLANG --version | tee "$W/clang-version"
echo "::endgroup::"

echo "::group::fetch $KREF"
mkdir -p "$K"
cd "$K"
git init -q .
git remote add origin https://github.com/torvalds/linux
git sparse-checkout set --cone tools/testing/selftests/bpf tools/lib/bpf tools/include \
  tools/scripts tools/build tools/bpf/bpftool tools/arch/x86/include include/uapi scripts
git fetch -q --depth 1 --filter=blob:none origin "$KREF"
git checkout -q FETCH_HEAD
git rev-parse HEAD | tee "$W/kernel-commit"
echo "::endgroup::"

echo "::group::libbpf"
make -C "$K/tools/lib/bpf" OUTPUT="$B/libbpf/" DESTDIR="$S" prefix= WERROR=0 EXTRA_CFLAGS="-g -O2 -Wno-error" all install_headers -j"$(nproc)"
echo "::endgroup::"


echo "::group::bpftool"
make -C "$K/tools/bpf/bpftool" WERROR=0 EXTRA_CFLAGS="-Wno-error" OUTPUT="$B/bpftool/" bootstrap -j"$(nproc)"
echo "::endgroup::"
fi

if [ "$PHASE" = progs ]; then
CLANG=$(ls /usr/bin/clang-[0-9]* | sort -V | tail -1 | xargs basename)
[ -f "$W/kernel/vmlinux.h" ] || { echo "no $W/kernel/vmlinux.h (kernel.sh)"; exit 1; }
cp "$W/kernel/vmlinux.h" "$S/include/vmlinux.h"
echo "::group::progs"
SYSINC=$($CLANG -v -E - </dev/null 2>&1 | sed -n '/<...> search starts here:/,/End of search list./{ s| \(/.*\)|-idirafter \1|p }' | tr '\n' ' ')
: >"$W/build-failures.txt"
for f in $(sed -n '/^\[progs\]/,/^\[verifier\]/p' "$LIST" | grep '\.c$'); do
  if [ ! -f "$SEL/progs/$f" ]; then
    echo "$f: not in $KREF" >>"$W/build-failures.txt"
    continue
  fi
  if ! $CLANG -g -Wall -D__TARGET_ARCH_x86 -mlittle-endian -I"$S/include" -I"$SEL" \
      -I"$K/tools/include/uapi" -I"$K/tools/include" -I"$SEL/libarena/include" \
      -std=gnu11 -fno-strict-aliasing -fms-extensions -Wno-compare-distinct-pointer-types \
      $SYSINC -Wno-microsoft-anon-tag -Wno-initializer-overrides -DENABLE_ATOMICS_TESTS \
      -O2 --target=bpfel -mcpu=v3 -c "$SEL/progs/$f" -o "$W/objs/${f%.c}.o" 2>"$W/objs/${f%.c}.log"; then
    echo "$f: $(grep -m1 'error' "$W/objs/${f%.c}.log" || head -1 "$W/objs/${f%.c}.log")" >>"$W/build-failures.txt"
    rm -f "$W/objs/${f%.c}.o"
  fi
done
ls "$W/objs"/*.o | wc -l
cat "$W/build-failures.txt"
echo "::endgroup::"

echo "::group::dumpers"
INC="-I$HERE -I$SEL -I$S/include -I$K/tools/include -I$K/tools/arch/x86/include -I$K/tools/include/uapi -I$K/tools/arch/x86/include/uapi"
LIBS="$B/libbpf/libbpf.a -lelf -lz"
gcc -O1 -g -w $INC "$HERE/dump_progs.c" $LIBS -o "$W/dump_progs"
RAWFILES=$(sed -n '/^\[verifier\]/,$p' "$LIST" | grep '\.c$')
python3 "$HERE/mkraw.py" "$SEL" "$SEL" $RAWFILES
gcc -O1 -g -w $INC "$SEL/raw_dump.c" "$SEL/cap_helpers.c" $LIBS -o "$W/dump_raw"
echo "::endgroup::"
fi
