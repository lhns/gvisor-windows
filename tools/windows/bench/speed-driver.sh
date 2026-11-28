#!/usr/bin/env bash
# Linux half of the speed table (docs/results/1w-speed-table.md): runs the workloads through a podman engine
# (podman --url unix://$SOCK) three times each. Usage: speed-driver.sh LABEL OUTFILE; env SOCK.
# Prints "SPEED <label> <name> <v1> <v2> <v3>" (seconds) lines; a failed command counts as "fail".
set -u
label=$1; out=$2; : >"$out"
here=$(cd "$(dirname "$0")" && pwd)
P="podman --url unix://$SOCK"
IMG=mirror.gcr.io/library/alpine:3.20; DEB=mirror.gcr.io/library/debian:12-slim
b64=$(base64 -w0 "$here/speed-inner.sh")
$P pull -q $IMG >/dev/null || { echo "pull of $IMG failed"; exit 1; }
names="forkexec_1000 files_create files_stat files_delete cpu_loop"
declare -A vals
secs() { echo "$(date +%s.%N) $1" | awk '{printf "%.2f", $1-$2}'; }
for i in 1 2 3; do
  res=$($P run --rm -e SPEED_SH=$b64 $IMG sh -c 'printf %s $SPEED_SH | base64 -d | sh'); rc=$?
  echo "$res"
  for n in $names; do
    v=$(echo "$res" | awk -v n=$n '$1=="RESULT" && $2==n {print $3}')
    [ $rc -eq 0 ] && [ -n "$v" ] || { echo "workload $n: exit $rc, no result"; v=fail; }
    vals[$n]+="$v "
  done
  $P rmi -f $DEB >/dev/null 2>&1
  t=$(date +%s.%N); if $P pull -q $DEB >/dev/null; then v=$(secs $t); else echo "pull failed"; v=fail; fi; vals[pull]+="$v "
  d=$(mktemp -d); printf 'FROM %s\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends file >/dev/null\n' $DEB >$d/Containerfile
  t=$(date +%s.%N); if $P build -q --no-cache -t speed-build $d >/dev/null; then v=$(secs $t); else echo "build failed"; v=fail; fi; vals[build]+="$v "
  $P rmi -f speed-build >/dev/null 2>&1
done
for n in "${!vals[@]}"; do echo "SPEED $label $n ${vals[$n]}" | tee -a "$out"; done
