#!/usr/bin/env bash
# Linux half of the app speed table (docs/results/1z-app-speed.md): pulls the images, then runs each app script of
# tools/windows/bench/apps through a podman engine (podman --url unix://$SOCK) three times, each in a fresh container.
# Usage: apps-driver.sh LABEL OUTFILE; env SOCK. Prints "SPEED <label> <name> <v1> <v2> <v3>"; a failure is "fail".
# Besides the scripts' results, "<script>_wall" is the host wall time of the whole `podman run`.
set -u
label=$1; out=$2; : >"$out"; : >"$out.items"
here=$(cd "$(dirname "$0")" && pwd)
P="podman --url unix://$SOCK"
apps=$(cat "$here/apps/set.txt")   # lines: script image [extra run args]
echo "$apps" | while read -r _ img _; do $P pull -q "$img" >/dev/null </dev/null || echo "pull of $img failed"; done
echo "$apps" | while read -r sc img extra; do
  b64=$( (cat "$here/apps/lib.sh"; cat "$here/apps/$sc.sh") | base64 -w0)
  for i in 1 2 3; do
    t0=$(date +%s.%N)
    res=$($P run --rm $extra -e APP_SH=$b64 "$img" sh -c 'printf %s $APP_SH | base64 -d | sh' 2>&1 </dev/null)
    echo "$res"
    echo "SPEED_ITEM ${sc}_wall $(echo "$(date +%s.%N) $t0" | awk '{printf "%.2f", $1-$2}')" >>"$out.items"
    echo "$res" | sed -n 's/^RESULT \([^ ]*\) \([^ ]*\)$/SPEED_ITEM \1 \2/p' >>"$out.items"
  done
  $P volume rm -f pgvol >/dev/null 2>&1 </dev/null
done
awk -v l="$label" '$1=="SPEED_ITEM" { v[$2] = v[$2] " " $3 } END { for (k in v) print "SPEED " l " " k v[k] }' "$out.items" | sort | tee "$out"
