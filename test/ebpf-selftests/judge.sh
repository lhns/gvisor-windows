#!/usr/bin/env bash
# Runs inside the judge VM (virtme-ng, root, <workdir> writable): the dumpers
# and the generator load every program on the a79543c1 kernel. Extra static
# programs of the Android census can be dropped in <workdir>/extra/ (executable
# files): each is run and its output kept in <workdir>/out/extra-<name>.txt.
#   usage: bash judge.sh <workdir>
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(cd "$1" && pwd)
mkdir -p "$W/out"
{ uname -a; date -u +%s; } >"$W/judge-uname"
# JIT off: no JIT in the Sentry; bpf_prog_stack_limit() gives MAX_BPF_STACK (512)
sysctl -w net.core.bpf_jit_enable=0
cat /proc/sys/net/core/bpf_jit_enable >"$W/judge-bpf-jit-enable"
bash "$HERE/dump.sh" "$W"
"$W/gen" -out "$W/out" "$W/progs.jsonl" "$W/raw.jsonl"
R=$?
if [ -x "$W/census" ]; then
  # Android census objects on the judge (ADR 0080): same loader as the host's 7.0 run
  for v in 4.19.0 6.6.0 native; do
    "$W/census" -d "$HERE/../ebpf-census/elf" "$v" >"$W/out/census-judge-$v.txt" 2>"$W/out/census-judge-$v.err"
  done
fi
if [ -d "$W/extra" ]; then
  for x in "$W"/extra/*; do
    [ -x "$x" ] && "$x" >"$W/out/extra-$(basename "$x").txt" 2>&1
  done
fi
echo $R >"$W/judge-exit"
exit $R
