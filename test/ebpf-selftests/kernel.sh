#!/usr/bin/env bash
# Builds the judge kernel (ADR 0080): Linux at $KREF with the BPF selftests
# config (defconfig + kvm_guest.config + the tree's selftests/bpf config,
# config.vm and config.x86_64 + kernel.fragment), and writes
# <workdir>/kernel/{bzImage,vmlinux.h,config,config-hash,pahole-version,gcc-version}.
# vmlinux.h comes from the built kernel's BTF with the bootstrap bpftool of
# `build.sh tree`.   usage: bash kernel.sh <workdir>
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mkdir -p "$1" && cd "$1" && pwd)
KREF=${KREF:-a79543c10b2022bbe6bc557a4c2f945f3b959e9e}
OUT=$W/kernel
mkdir -p "$OUT"

sudo apt-get update -q
sudo apt-get install -y -q flex bison libssl-dev libelf-dev bc dwarves cpio rsync xz-utils
KSRC=/mnt/ksrc
sudo mkdir -p "$KSRC" && sudo chown "$(id -u):$(id -g)" "$KSRC"
echo "::group::fetch $KREF"
git -C "$KSRC" init -q .
git -C "$KSRC" remote add origin https://github.com/torvalds/linux
git -C "$KSRC" fetch -q --depth 1 origin "$KREF"
git -C "$KSRC" checkout -q FETCH_HEAD
echo "::endgroup::"
cd "$KSRC"
# x86_64 forces CONFIG_BPF_JIT_ALWAYS_ON (ARCH_WANT_BPF_JIT_ALWAYS_ON hides the prompt);
# the judge must run with the JIT off (kernel.fragment, bpf_jit_enable=0), so make it a plain option.
sed -i 's/ if !ARCH_WANT_BPF_JIT_ALWAYS_ON$//; s/^\tdefault ARCH_WANT_BPF_JIT_ALWAYS_ON$/\tdefault n/' kernel/bpf/Kconfig
git diff --stat kernel/bpf/Kconfig
SELC=tools/testing/selftests/bpf
make defconfig
make kvm_guest.config
# later fragments win; the BPF configs are the kernel's own CI set
./scripts/kconfig/merge_config.sh -m .config "$SELC/config" "$SELC/config.vm" "$SELC/config.x86_64" "$HERE/kernel.fragment"
make olddefconfig
grep -E '^(# )?CONFIG_(BPF_JIT_ALWAYS_ON|DEBUG_INFO_BTF|BPF_SYSCALL|BPF_JIT|VIRTIO_PCI|9P_FS|VIRTIO_FS|OVERLAY_FS|SERIAL_8250_CONSOLE)=' .config
pahole --version | tee "$OUT/pahole-version"
gcc --version | head -1 | tee "$OUT/gcc-version"
echo "::group::build"
make -j"$(nproc)" bzImage vmlinux 2>&1 | tail -n 40
echo "::endgroup::"
cp arch/x86/boot/bzImage "$OUT/bzImage"
cp .config "$OUT/config"
sha256sum .config | cut -d' ' -f1 | tee "$OUT/config-hash"
"$W/build/bpftool/bootstrap/bpftool" btf dump file vmlinux format c >"$OUT/vmlinux.h"
wc -l "$OUT/vmlinux.h"
ls -l "$OUT"
