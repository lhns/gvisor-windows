#!/usr/bin/env bash
# Linux half of pgstart-run.ps1 (docs/results/3b-stage2-pg-start-fsync.md): RUNS x pgstart.sh, SETS x fsync.sh,
# 3 x cpu.sh and synctrace.sh through a podman engine (unix://$SOCK), each in a fresh container.
# Usage: pgstart-driver.sh LABEL OUTFILE; env SOCK, RUNS (7), SETS (5). Prints "SPEED <label> <name> <v>...".
set -u
label=$1; out=$2; : >"$out.items"
here=$(cd "$(dirname "$0")" && pwd)
P="podman --url unix://$SOCK"
pg=docker.io/library/postgres:16; py=docker.io/library/python:3.12-slim
for img in $pg $py; do $P pull -q $img >/dev/null </dev/null || echo "pull of $img failed"; done
run() {  # run SCRIPT IMAGE N [wall]
  b64=$( (cat "$here/apps/lib.sh"; cat "$here/apps/$1.sh") | base64 -w0)
  for i in $(seq 1 "$3"); do
    t0=$(date +%s.%N)
    res=$($P run --rm -v pgvol:/pgdata -e APP_SH=$b64 "$2" sh -c 'printf %s $APP_SH | base64 -d | sh' 2>&1 </dev/null)
    echo "$res"
    [ -n "${4:-}" ] && echo "SPEED_ITEM ${1}_wall $(echo "$(date +%s.%N) $t0" | awk '{printf "%.2f", $1-$2}')" >>"$out.items"
    echo "$res" | sed -n 's/^RESULT \([^ ]*\) \([^ ]*\)$/SPEED_ITEM \1 \2/p' >>"$out.items"
  done
}
run pgstart $pg "${RUNS:-7}" wall
run fsync $pg "${SETS:-5}"
run cpu $py 3
run synctrace $pg 1
$P volume rm -f pgvol >/dev/null 2>&1 </dev/null
awk -v l="$label" '$1=="SPEED_ITEM" { v[$2] = v[$2] " " $3 } END { for (k in v) print "SPEED " l " " k v[k] }' "$out.items" | sort | tee "$out"
