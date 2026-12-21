#!/bin/sh
# Builds the amd64 vDSO (pkg/sentry/loader/vdsodata/vdso_amd64.so) from these
# sources, as upstream's Bazel rule does (vdso/BUILD at google/gvisor
# b5452935c, the base of the go-branch merge c37b92619e): its copts and
# linkopts, after the default compile flags of its crosstool (coral crosstool
# 8e885509, fastbuild, default link flags off). Upstream's binary came from
# g++ 11.4.0 of Ubuntu 22.04; run this in ubuntu:22.04 with g++ installed
# (the windows-sentry-guests workflow, job vdso).
#
# usage: vdso/build.sh OUT [extra compiler flags]; run from the repository root.
set -eu
out=$1
shift
CXX=${CXX:-g++}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Crosstool defaults, the rule's copts, the repository's -fno-exceptions, then
# the crosstool's unfiltered flags: the order Bazel passes them in.
cflags="-U_FORTIFY_SOURCE -fstack-protector -Wall -Wunused-but-set-parameter \
-Wno-free-nonheap-object -fno-omit-frame-pointer -fPIC -iquote . \
-std=c++17 -Wno-error=maybe-uninitialized \
-O2 -std=c++11 -fPIC -fno-sanitize=all -fno-stack-protector \
-fno-exceptions \
-no-canonical-prefixes -fno-canonical-system-headers -Wno-builtin-macro-redefined"

for s in vdso vdso_time; do
  # shellcheck disable=SC2086
  "$CXX" $cflags -D__DATE__='"redacted"' -D__TIMESTAMP__='"redacted"' -D__TIME__='"redacted"' "$@" \
    -c "vdso/$s.cc" -o "$tmp/$s.o"
done

"$CXX" -shared -o "$out" -Wl,--no-as-needed -Wl,-S "$tmp/vdso.o" "$tmp/vdso_time.o" \
  -nostdlib -Wl,-soname=linux-vdso.so.1 -Wl,--hash-style=sysv -Wl,--no-undefined \
  -Wl,-Bsymbolic -Wl,-z,max-page-size=4096 -Wl,-z,common-page-size=4096 \
  -Wl,-T,vdso/vdso_amd64.lds
