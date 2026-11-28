#!/usr/bin/env bash
# Linux half of the speed table (docs/results/1w-speed-table.md): runs the workloads through a podman engine
# (podman --url unix://$SOCK) three times each. Usage: speed-driver.sh LABEL OUTFILE; env SOCK.
# Prints "SPEED <label> <name> <v1> <v2> <v3>" (seconds) lines.
set -u
label=$1; out=$2; : >"$out"
here=$(cd "$(dirname "$0")" && pwd)
P="podman --url unix://$SOCK"
IMG=mirror.gcr.io/library/alpine:3.20; DEB=mirror.gcr.io/library/debian:12-slim
b64=$(base64 -w0 "$here/speed-inner.sh")
$P pull -q $IMG >/dev/null
declare -A vals
for i in 1 2 3; do
  while read -r _ name v; do vals[$name]+="$v "; done < <($P run --rm -e SPEED_SH=$b64 $IMG sh -c 'printf %s $SPEED_SH | base64 -d | sh' | grep ^RESULT)
  $P rmi -f $DEB >/dev/null 2>&1; t=$(date +%s.%N); $P pull -q $DEB >/dev/null; vals[pull]+="$(echo "$(date +%s.%N) $t" | awk '{printf "%.2f", $1-$2}') "
  d=$(mktemp -d); printf 'FROM %s\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends file >/dev/null\n' $DEB >$d/Containerfile
  t=$(date +%s.%N); $P build -q --no-cache -t speed-build $d >/dev/null; vals[build]+="$(echo "$(date +%s.%N) $t" | awk '{printf "%.2f", $1-$2}') "
  $P rmi -f speed-build >/dev/null 2>&1
done
for n in "${!vals[@]}"; do echo "SPEED $label $n ${vals[$n]}" | tee -a "$out"; done
