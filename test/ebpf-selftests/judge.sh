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
bash "$HERE/dump.sh" "$W"
"$W/gen" -out "$W/out" "$W/progs.jsonl" "$W/raw.jsonl"
R=$?
if [ -d "$W/extra" ]; then
  for x in "$W"/extra/*; do
    [ -x "$x" ] && "$x" >"$W/out/extra-$(basename "$x").txt" 2>&1
  done
fi
echo $R >"$W/judge-exit"
exit $R
