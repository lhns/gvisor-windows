#!/usr/bin/env bash
# run.sh OUT [RUNSC_DIR]: the Linux parity cases. Each test/parity/*.c is a
# static, self-checking C program (parity.h: exit 0 pass, 77 skip, else fail)
# run as root in a privileged ubuntu container twice: natively (runc, the
# control: the case must pass there, or it tests the wrong rule) and under
# runsc built from this tree (systrap). Optional lines in a case:
#   // parity-runsc-flags: --foo --bar    extra runsc flags for that case
#   // parity-docker-flags: --tmpfs /x    extra docker run flags (both sides)
#   // parity-mount: REPO_DIR:/dst:ro     bind a directory of the repo (path from its root)
#   // parity-defects: site1 site2        netstack defects (ADR 0087, the lines
#                                         "netstack defect <site> ...") the case is
#                                         expected to hit under runsc; any other
#                                         site in the Sentry's log fails the case
#                                         (verdict "DEFECT: <sites>")
#   // parity-skip: why                   prepared case, not run yet
#   // parity-runsc-only: why             no native control possible (e.g. the
#                                         sandbox's root pid namespace): runs
#                                         only under runsc and must pass there
# <case>.fixture.sh, if present, runs on the host first with the /t directory as
# argument (it may use sudo) and puts the case's input files there.
# RUNSC_DIR holds runsc and gvisor-bin/gvisor_sentry (default /opt/gv).
# Env: PARITY_ONLY, a regexp of case names to run.
# Exit 1 if any case fails natively, or passes natively and not under runsc.
set -euo pipefail
OUT=$(realpath -m "$1"); GV=${2:-/opt/gv}
SRC=$(cd "$(dirname "$0")" && pwd)
BIN="$OUT/bin"; LOG="$OUT/log"
mkdir -p "$BIN" "$LOG"

cases=()
for c in "$SRC"/*.c; do
  n=$(basename "$c" .c)
  grep -q '^// parity-skip' "$c" && continue
  [[ -n "${PARITY_ONLY:-}" && ! "$n" =~ $PARITY_ONLY ]] && continue
  gcc -O1 -static -pthread -I"$SRC" -o "$BIN/$n" "$c"
  # Host-side fixtures (disk images and the like): $SRC/<case>.fixture.sh OUTDIR
  # writes next to the binaries, so they appear in /t.
  [ -f "$SRC/$n.fixture.sh" ] && bash "$SRC/$n.fixture.sh" "$BIN"
  cases+=("$n")
done
[ ${#cases[@]} -gt 0 ] || { echo "no cases"; exit 1; }

DEFECT_LOG=/tmp/parity-runsc
flag() { sed -n "s#^// parity-$2: ##p" "$SRC/$1.c" | head -1; }

# One docker runtime per distinct set of runsc flags.
declare -A rt
json='{"runtimes":{'; i=0
for n in "${cases[@]}"; do
  f=$(flag "$n" runsc-flags)
  if [ -z "${rt[x$f]:-}" ]; then
    rt[x$f]=runsc$i
    # The Sentry logs warnings (netstack defects) to the debug log even without
    # --debug; runsc creates the directory.
    args='"--platform=systrap","--debug-log='$DEFECT_LOG'/"'
    for a in $f; do args+=",\"$a\""; done
    [ $i -gt 0 ] && json+=','
    json+="\"runsc$i\":{\"path\":\"$GV/runsc\",\"runtimeArgs\":[$args]}"
    i=$((i + 1))
  fi
done
json+='}}'
echo "$json" | sudo tee /etc/docker/daemon.json
sudo systemctl restart docker
docker pull -q ubuntu:24.04 >/dev/null
# Ubuntu 24.04 lets an unprivileged user namespace in but strips its capabilities
# (AppArmor); the *_unpriv cases need the plain kernel behaviour.
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 || true

run() { # run NAME RUNTIME SIDE
  local d m mnt=(); d=$(flag "$1" docker-flags); m=$(flag "$1" mount)
  if [ -n "$m" ]; then mnt=(-v "$SRC/../../${m%%:*}:${m#*:}"); fi
  set +e
  # shellcheck disable=SC2086
  timeout 300 docker run --rm --privileged $d "${mnt[@]}" ${2:+--runtime=$2} -v "$BIN:/t:ro" ubuntu:24.04 "/t/$1" > "$LOG/$1.$3.txt" 2>&1
  echo $?
  set -e
}
word() { case $1 in -) echo - ;; 0) echo pass ;; 77) echo skip ;; 124) echo timeout ;; *) echo "fail($1)" ;; esac; }

bad=0
printf '%-32s %-10s %-10s %s\n' case native runsc verdict | tee "$OUT/summary.txt"
for n in "${cases[@]}"; do
  if grep -q '^// parity-runsc-only' "$SRC/$n.c"; then a=-; else a=$(run "$n" "" native); fi
  sudo rm -rf "$DEFECT_LOG"
  b=$(run "$n" "${rt[x$(flag "$n" runsc-flags)]}" runsc)
  # Defect sites the Sentry logged that the case does not list.
  hits=$(sudo grep -rhs 'netstack defect ' "$DEFECT_LOG" || true)
  sites=$(sed -n 's/.*netstack defect \([a-z0-9_]*\) .*/\1/p' <<<"$hits" | sort -u | grep -vxF -f <(tr ' ' '\n' <<<"$(flag "$n" defects)") | tr '\n' ' ' || true)
  v=ok
  if [ "$a" = - ]; then [ "$b" = 0 ] && v="(runsc only)" || { v="GAP: runsc-only case fails"; bad=1; }
  elif [ "$a" != 0 ] && [ "$a" != 77 ]; then v="BAD: fails natively"; bad=1
  elif [ "$a" = 0 ] && [ "$b" != 0 ]; then v="GAP: runsc differs"; bad=1
  elif [ "$a" = 77 ]; then v="(native skip)"; fi
  if [ -n "${sites// /}" ]; then
    v="DEFECT: ${sites% }"; bad=1; echo "--- $n: netstack defects"; echo "$hits"
  fi
  printf '%-32s %-10s %-10s %s\n' "$n" "$(word "$a")" "$(word "$b")" "$v" | tee -a "$OUT/summary.txt"
done
for n in "${cases[@]}"; do
  grep -q . "$LOG/$n.runsc.txt" && { echo "--- $n (runsc)"; head -40 "$LOG/$n.runsc.txt"; }
done
exit $bad
