#!/bin/bash
# eBPF census, after a native redroid boot (run as root on the runner).
# usage: collect.sh OUT CONTAINER BPFTOOL   (needs APATH in the environment)
# Never fails the job: every probe records what it gets.
O=$1; C=$2; BT=$3
mkdir -p "$O/xlated" "$O/elf" "$O/android" "$O/tp"
X() { timeout 120 docker exec -e PATH="$APATH" "$C" /system/bin/sh -c "$1"; }
Q() { f=$(echo "$1" | tr -c 'a-zA-Z0-9' _ | cut -c1-70); { echo "\$ $1"; X "$1"; echo "exit=$?"; } > "$O/android/$f.txt" 2>&1; }

# Kernel-wide view (the runner runs nothing else that loads programs).
"$BT" version > "$O/bpftool-version.txt" 2>&1
for w in prog map; do "$BT" -j $w show > "$O/$w-show.json" 2>&1; "$BT" $w show > "$O/$w-show.txt" 2>&1; done
for w in "cgroup tree" net perf "btf list" "link show"; do
  f=$(echo "$w" | tr ' ' -); "$BT" -j $w > "$O/$f.json" 2>&1; "$BT" $w > "$O/$f.txt" 2>&1
done
for id in $(jq -r '.[].id' "$O/prog-show.json" 2>/dev/null); do
  "$BT" prog dump xlated id "$id" > "$O/xlated/$id.txt" 2>&1
done

# Inside the container: pinned paths (bpffs is in its mount namespace), holders, mmaps.
docker cp "$BT" "$C:/data/local/tmp/bpftool" && X 'chmod 755 /data/local/tmp/bpftool'
for w in prog map; do X "/data/local/tmp/bpftool -f -j $w show" > "$O/$w-show-pinned.json" 2>&1; done
X 'ls -laRn /sys/fs/bpf' > "$O/pins.txt" 2>&1
X 'find /sys/fs/bpf -type f | wc -l; find /sys/fs/bpf -type f -name "prog_*" | wc -l; find /sys/fs/bpf -type f -name "map_*" | wc -l' > "$O/pins-count.txt" 2>&1
X 'cat /proc/mounts | grep -E "bpf|cgroup"' > "$O/mounts-bpf.txt" 2>&1
X 'for p in /proc/[0-9]*; do n=$(ls -l $p/fd 2>/dev/null | grep -c "bpf-"); [ "$n" -gt 0 ] && echo "$(cat $p/comm) pid=${p#/proc/} uid=$(stat -c %u $p) bpf_fds=$n $(ls -l $p/fd 2>/dev/null | grep -o "bpf-[a-z]*" | sort | uniq -c | tr -s " \n" " ")"; done' > "$O/bpf-fd-holders.txt" 2>&1
X 'for p in /proc/[0-9]*; do grep "bpf" $p/maps 2>/dev/null | sed "s|^|$(cat $p/comm 2>/dev/null) pid=${p#/proc/} |"; done' > "$O/bpf-mmaps.txt" 2>&1
X 'for c in iptables ip6tables; do for t in raw mangle filter nat; do echo "== $c -t $t"; $c -w -t $t -S 2>&1; done; done' > "$O/iptables.txt" 2>&1
IPTV='for c in iptables ip6tables; do for t in raw mangle filter; do echo "== $c -t $t"; $c -w -t $t -L -v -n 2>&1 | grep -E "Chain|bpf|penalty|happy|data_saver"; done; done'
X '/data/local/tmp/bpftool net; /data/local/tmp/bpftool -j net' > "$O/net-container.txt" 2>&1
X 'ip -d link; tc qdisc show; tc filter show dev eth0 ingress; tc filter show dev eth0 egress' > "$O/tc-container.txt" 2>&1
X 'getprop ro.build.fingerprint; getprop ro.build.version.release; getprop ro.build.type; getprop bpf.progs_loaded; grep -o "<apex-info [^>]*tethering[^>]*>" /apex/apex-info-list.xml' > "$O/build.txt" 2>&1
X 'ls -laR /apex/*/etc/bpf /system/etc/bpf /vendor/etc/bpf /system_ext/etc/bpf /product/etc/bpf 2>&1; find / -xdev -name "*.o" 2>/dev/null | grep -i bpf' > "$O/elf-locations.txt" 2>&1
X 'tar -cf - /apex/com.android.tethering/etc/bpf /system/etc/bpf /vendor/etc/bpf 2>/dev/null' > "$O/elf.tar" 2>/dev/null
tar -xf "$O/elf.tar" -C "$O/elf" 2>&1 | head -5

# system_server restarts once natively (tethering crash ~35 s after boot); wait for it.
sleep 30
for i in $(seq 1 40); do X 'service check connectivity' 2>/dev/null | grep -q ': found' && break; sleep 3; done
sleep 10
X 'service check connectivity; service check netd' > "$O/services.txt" 2>&1
# What the programs are for: traffic accounting, data saver, firewall (native expectations).
Q 'dumpsys connectivity trafficcontroller'
Q 'ip -o addr; ip route; ip rule'
Q 'ping -c 3 -W 2 8.8.8.8'
Q 'su shell ping -c 3 -W 2 8.8.8.8'
Q 'dumpsys netstats --uid'
Q 'dumpsys netstats detail'
Q 'cmd netpolicy get restrict-background'
Q 'cmd netpolicy set restrict-background true; cmd netpolicy get restrict-background'
Q 'dumpsys connectivity trafficcontroller | grep -iE -A3 "data.saver|DataSaver|configuration"'
Q 'cmd netpolicy set restrict-background false'
Q 'cmd connectivity set-chain3-enabled true; cmd connectivity set-package-networking-enabled false com.android.shell; su shell ping -c 2 -W 2 8.8.8.8; cmd connectivity set-package-networking-enabled true com.android.shell; cmd connectivity set-chain3-enabled false'
Q 'dumpsys connectivity trafficcontroller'
for w in prog; do "$BT" -j $w show > "$O/$w-show-after-traffic.json" 2>&1; done
X "$IPTV" > "$O/iptables-counters-after-traffic.txt" 2>&1

# Tracepoint formats for every tracepoint a program section names, and the bpf sysctls.
for t in $(python3 -I "$(dirname "$0")/analyze.py" tplist "$O/elf" 2>/dev/null); do
  T=/sys/kernel/tracing/events/$t; d="$O/tp/$(echo "$t" | tr / _)"
  if [ -r "$T/format" ]; then cat "$T/format" > "$d.format"; else echo "absent on $(uname -r)" > "$d.format"; fi
done
for f in /proc/sys/kernel/unprivileged_bpf_disabled /proc/sys/net/core/bpf_jit_enable /proc/sys/net/core/bpf_jit_kallsyms /proc/sys/net/core/bpf_jit_harden /proc/sys/kernel/bpf_stats_enabled; do
  echo "$f host=$(cat $f 2>&1) container=$(X "cat $f" 2>&1)"
done > "$O/sysctls.txt"
exit 0
