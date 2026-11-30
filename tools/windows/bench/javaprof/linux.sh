#!/usr/bin/env bash
# Linux half of the Java speed diagnosis: each step of step.sh, three times, under runc and under upstream runsc (systrap).
# Usage: linux.sh <out file> <name:variant>...   (after build.sh; installs the latest runsc release)
set -uo pipefail
out=$1; shift
u=https://storage.googleapis.com/gvisor/releases/release/latest/x86_64
(cd /tmp && wget -q $u/runsc $u/runsc.sha512 && sha512sum -c runsc.sha512 && sudo install -m 755 runsc /usr/local/bin/runsc)
sudo /usr/local/bin/runsc install -- --platform=systrap && sudo systemctl restart docker
runsc --version | head -1 | tee -a "$out"
for rt in runc runsc; do
  for s in "$@"; do
    for i in 1 2 3; do
      r=$(docker run --rm --runtime=$rt javaprof sh /jp/step.sh ${s%%:*} ${s#*:} 2>&1 | tee /dev/stderr | grep '^RESULT' | cut -d' ' -f3-)
      echo "JP linux-$rt $s ${r:-fail}" | tee -a "$out"
    done
  done
done
