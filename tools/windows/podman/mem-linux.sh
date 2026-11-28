#!/usr/bin/env bash
# Linux twin of mem-run.ps1 (docs/results/1v-engine-memory.md): podman in a runsc (systrap) sandbox started by docker
# (harness/engine-runsc.sh, runtime runsc-mem: --overlay2=root:memory --profile), storage on a host folder; memory of the
# sandbox processes at three points. Needs harness/install.sh with BUILD_RUNSC=1 first. Usage: mem-linux.sh OUT
set -u
out=$1; mkdir -p "$out"
h=$(cd "$(dirname "$0")/../../.." && pwd)/test/e2e/podman-acceptance/harness
sudo jq '.runtimes["runsc-mem"] = {path: "/usr/local/bin/runsc", runtimeArgs: ["--platform=systrap","--net-raw","--in-sandbox-cgroup=v2","--allow-packet-socket-write","--overlay2=root:memory","--profile"]}' \
  /etc/docker/daemon.json > /tmp/daemon.json && sudo cp /tmp/daemon.json /etc/docker/daemon.json && sudo systemctl restart docker
export RUNTIME=runsc-mem STORAGE=hostdir SOCK=/tmp/podman-runsc.sock
t0=$(date +%s); "$h/engine-runsc.sh" start || { echo "engine did not start"; exit 1; }
echo "engine answers after $(( $(date +%s) - t0 )) s"
cid=$(docker inspect -f '{{.Id}}' podman-in-runsc)
kb() { awk -v k="$1:" '$1==k {print int($2/1024)}' "/proc/$2/status"; }
point() {
  local name=$1 tot=0
  echo "MEMORY linux $name:"
  for p in $(pgrep -f "$cid"); do
    local comm; comm=$(cat /proc/$p/comm 2>/dev/null) || continue
    local rss; rss=$(kb VmRSS $p)
    tot=$((tot + rss))
    local mfd; mfd=$(sudo awk '/memfd:runsc-memory/ {m=1; next} /^[0-9a-f]+-/ {m=0} m && $1=="Rss:" {s+=$2} END {print int(s/1024)}' /proc/$p/smaps)
    local msz; msz=$(sudo find /proc/$p/fd -lname '/memfd:runsc-memory*' 2>/dev/null | head -1 | xargs -r sudo stat -L -c %s 2>/dev/null)
    echo "  $comm pid $p: RSS $rss MB (anon $(kb RssAnon $p), file $(kb RssFile $p), shmem $(kb RssShmem $p)); memory file mapped resident $mfd MB, size $(( ${msz:-0} / 1048576 )) MB"
  done
  local kids=0 krss=0
  for k in $(for p in $(pgrep -f "$cid"); do pgrep -P "$p"; done); do
    pgrep -f "$cid" | grep -qx "$k" && continue
    local v; v=$(kb VmRSS $k 2>/dev/null); kids=$((kids + 1)); krss=$((krss + ${v:-0}))
  done
  echo "  total RSS $tot MB; $kids child processes (systrap stubs) RSS $krss MB (memory-file pages counted per process)"
  local root; root=$(pgrep -af "$cid" | grep -o -- '--root=[^ ]*' | head -1 | cut -d= -f2)
  sudo runsc --root "$root" debug --profile-heap="$out/linux-$name.heap.pprof" "$cid" >/dev/null 2>&1 || echo "  (no heap profile)"
  sudo runsc --root "$root" events --stats "$cid" 2>/dev/null | jq -c '.data.memory // .data' | head -c 600; echo
}
point started
echo "podman run: $(podman --url unix://$SOCK run --rm mirror.gcr.io/library/alpine:3.20 echo ok 2>&1)"
point first-container
sleep 30
point idle30
sudo chmod a+r "$out"/* 2>/dev/null
"$h/engine-runsc.sh" stop
