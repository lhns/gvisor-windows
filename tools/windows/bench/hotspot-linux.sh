#!/usr/bin/env bash
# Linux controls of the flush count of one `podman run --rm alpine true` (docs/results/3zf-run-hotspot.md): the sync
# syscalls of the measured run (after a warm-up run), by file, in three engines:
#  - stock: the runner's rootless apt Podman, strace -f over the client process (local mode: it is the engine), with its
#    default database and with --db-backend sqlite;
#  - p62: Podman 6.2.0 (the Windows engine's image) rootful in a privileged runc container, strace -f attached to the
#    service process around the measured run;
#  - runsc: the same image in this branch's runsc (systrap; the release's netavark fails on netlink) as the Windows
#    engine runs it, runsc --strace.
# Needs test/e2e/podman-acceptance/harness/install.sh done (BUILD_RUNSC=1; podman, docker runtimes). Writes to $1 (out dir).
set -uo pipefail
# rc <leg> <cmd...>: runs a command and records its exit code in $out/exit-codes.txt
rc() { local l=$1; shift; "$@"; echo "$l $? $*" >> "$out/exit-codes.txt"; }
out=$(realpath -m "$1"); mkdir -p "$out"
h=$(cd "$(dirname "$0")/../../.." && pwd)/test/e2e/podman-acceptance/harness
img=mirror.gcr.io/library/alpine:3.20
P62=quay.io/podman/stable:v6.2.0
SYS=fsync,fdatasync,sync_file_range,syncfs,sync,msync
sudo apt-get install -y -qq strace >/dev/null

# stock rootless, default database and sqlite (each with its own warm-up)
podman --version | tee "$out/stock-version.txt"
podman info --format '{{.Host.DatabaseBackend}}' | tee -a "$out/stock-version.txt"
podman pull -q $img >/dev/null
for db in default sqlite; do
  a=(); [ $db = sqlite ] && a=(--db-backend sqlite)
  rc stock-$db podman "${a[@]}" run --rm $img true
  sleep 2
  rc stock-$db strace -f -y -qq -e trace=$SYS -o "$out/strace-stock-$db.txt" podman "${a[@]}" run --rm $img true
  sleep 2   # (podman's cleanup process is a child: strace waits for it)
done

# p62: the Windows engine's Podman, natively
sudo mkdir -p /srv/p62 /tmp/p62
docker run -d --name p62 --privileged --user root --entrypoint '' \
  -v /srv/p62:/var/lib/containers -v /tmp/p62:/run/p62 \
  -v "$h/containers.conf:/etc/containers/containers.conf:ro" -v "$h/storage.conf:/etc/containers/storage.conf:ro" \
  -e CONTAINERS_STORAGE_CONF=/etc/containers/storage.conf \
  $P62 sh -c 'exec podman system service --time=0 unix:///run/p62/podman.sock' >/dev/null
for _ in $(seq 1 60); do sudo test -S /tmp/p62/podman.sock && break; sleep 1; done
sudo chmod 666 /tmp/p62/podman.sock
pc() { podman --url unix:///tmp/p62/podman.sock "$@"; }
pc version --format '{{.Server.Version}}' | tee "$out/p62-version.txt"
pc pull -q $img >/dev/null
rc p62 pc run --rm $img true; sleep 3
spid=$(docker inspect -f '{{.State.Pid}}' p62)
sudo strace -f -y -qq -e trace=$SYS -o "$out/strace-p62.txt" -p "$spid" & st=$!
sleep 2
rc p62 pc run --rm $img true
sleep 3
sudo kill -INT $st; wait $st 2>/dev/null
docker logs p62 > "$out/p62-service.log" 2>&1; docker rm -f p62 >/dev/null

# runsc: the same image in runsc with --strace of the sync syscalls
sudo rm -rf /tmp/rdbg; sudo mkdir -p /tmp/rdbg
sudo jq --arg s "$SYS" '.runtimes["runsc-strace"] = {path: "/usr/local/bin/runsc", runtimeArgs: ["--platform=systrap","--net-raw","--in-sandbox-cgroup=v2","--allow-packet-socket-write","--overlay2=root:memory","--debug","--debug-log=/tmp/rdbg/","--strace",("--strace-syscalls=" + $s)]}' /etc/docker/daemon.json > /tmp/daemon.json
sudo cp /tmp/daemon.json /etc/docker/daemon.json && sudo systemctl restart docker
RUNTIME=runsc-strace STORAGE=hostdir SOCK=/tmp/podman-runsc.sock PODMAN_IMAGE=$P62 $h/engine-runsc.sh start || exit 1
pr() { podman --url unix:///tmp/podman-runsc.sock "$@"; }
pr pull -q $img >/dev/null
rc runsc pr run --rm $img true; sleep 3
sizes() { sudo find /tmp/rdbg -type f -printf '%f=%s,' ; }
echo "before $(sizes)" > "$out/runsc.frames"
for i in 1 2 3; do rc runsc pr run --rm $img true; sleep 3; echo "after$i $(sizes)" >> "$out/runsc.frames"; done
RUNTIME=runsc-strace $h/engine-runsc.sh stop
sudo mkdir -p "$out/logs-runsc"; sudo cp /tmp/rdbg/* "$out/logs-runsc/"; sudo chown -R "$(id -u)" "$out"
exit 0
