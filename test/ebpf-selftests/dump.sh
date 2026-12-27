#!/usr/bin/env bash
# Runs the dumpers built by build.sh (as root): progs.jsonl and raw.jsonl in <workdir>.
#   usage: sudo bash dump.sh <workdir>
set -uo pipefail
W=$(cd "$1" && pwd)
: >"$W/progs.jsonl"
: >"$W/dump-errors.txt"
for o in "$W"/objs/*.o; do
  n=$(basename "$o" .o).c
  "$W/dump_progs" "$o" "$n" >>"$W/progs.jsonl" 2>>"$W/dump-errors.txt" ||
    echo "$n: dump_progs exit $?" >>"$W/dump-errors.txt"
done
# why do all verifier_ctx.c cases fail to prepare? (libbpf debug log, head only)
if [ -f "$W/objs/verifier_ctx.o" ]; then
  EBPF_DUMP_DEBUG=1 "$W/dump_progs" "$W/objs/verifier_ctx.o" verifier_ctx.c 2>&1 >/dev/null | grep -v "^\[\|DECL_TAG\|type_id\|found program\|elf: section\|relo #\|found data map\|found extern" | head -80 >"$W/dump-ctx-debug.txt"
fi
"$W/dump_raw" "$W/raw.jsonl" >"$W/raw-stdout.txt" 2>>"$W/dump-errors.txt" ||
  echo "raw: dump_raw exit $?" >>"$W/dump-errors.txt"
wc -l "$W/progs.jsonl" "$W/raw.jsonl"
tail -n 30 "$W/dump-errors.txt"
exit 0
