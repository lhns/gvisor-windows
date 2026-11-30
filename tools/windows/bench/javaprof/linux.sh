#!/usr/bin/env bash
# Linux half of the Java speed diagnosis: each step of step.sh, three times, under runc and under this branch's runsc
# (systrap, the runtime flags of appspeed-linux). Usage: linux.sh <out file> <name:variant[:warm]>...
# (after build.sh loaded the javaprof image and install.sh installed runsc)
set -uo pipefail
out=$1; shift
sudo jq '.runtimes["runsc-speed"] = {path: "/usr/local/bin/runsc", runtimeArgs: ["--platform=systrap","--net-raw","--in-sandbox-cgroup=v2","--allow-packet-socket-write","--overlay2=root:memory"]}' /etc/docker/daemon.json > /tmp/daemon.json
sudo cp /tmp/daemon.json /etc/docker/daemon.json && sudo systemctl restart docker
runsc --version | head -1 | tee -a "$out"
for rt in runc runsc-speed; do
  for s in "$@"; do
    IFS=: read -r name variant flag <<<"$s"
    for i in 1 2 3; do
      r=$(docker run --rm --runtime=$rt javaprof sh /jp/step.sh "$name" "${variant:-base}" "${flag:-}" 2>&1 | tee /dev/stderr | grep '^RESULT' | cut -d' ' -f3-)
      echo "JP linux-$rt $s ${r:-fail}" | tee -a "$out"
    done
  done
done
