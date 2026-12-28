#!/bin/bash
# ADR 0079 milestone 4: do netd's BPF programs do their job? verify.sh CONTAINER DIR
# writes DIR/verify.txt (one PASS/FAIL line per check) and DIR/verify-log.txt (every
# command, its rc and output). Traffic goes to a listener on the docker bridge gateway
# (netd does not count or filter loopback): port 8701 sends N bytes, 8702 reads N.
# Checks: per-uid accounting (app_uid_stats_map deltas, netstats), INTERNET permission
# (socket create hook), data saver (xt_bpf allow/deny lists on a costly eth0, simulated
# as BandwidthController does minus its quota2 rule) and the per-app firewall (OEM_DENY_3
# chain, cgroup skb). Everything it changes is undone at the end. Never fails.
c=$1 d=$2; mkdir -p "$d"
APATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin
L="$d/verify-log.txt" V="$d/verify.txt"; : > "$L"; : > "$V"
N=262144
dx() { timeout "${2:-40}" docker exec -e PATH=$APATH "$c" /system/bin/sh -c "$1" 2>&1; }
run() { local o rc; o=$(dx "$2" "${3:-40}"); rc=$?; printf '## [%s] %s\n(rc=%s)\n%s\n' "$1" "$2" "$rc" "$o" >> "$L"; printf '%s' "$o"; }
res() { echo "$1: $2 ($3)" | tee -a "$V"; }
GW=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.Gateway}}{{end}}' "$c")
python3 - "$GW" $N > "$d/verify-srv.txt" 2>&1 <<'EOF' &
import socket, sys, threading
gw, n = sys.argv[1], int(sys.argv[2])
def serve(port, send):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((gw, port)); s.listen(16)
    while True:
        c, a = s.accept(); c.settimeout(10); got = 0
        try:
            if send: c.sendall(b'x' * n)
            else:
                while got < n:
                    b = c.recv(65536)
                    if not b: break
                    got += len(b)
        except OSError: pass
        print(port, a, 'sent' if send else 'got', n if send else got, flush=True); c.close()
for p, snd in ((8701, True), (8702, False)): threading.Thread(target=serve, args=(p, snd), daemon=True).start()
threading.Event().wait(1800)
EOF
SRV=$!; sleep 1
as() { [ "$1" = 0 ] && echo "" || echo "su $1,$1,3003 "; }  # prefix that runs as uid $1
get() { run "get-$1-$2" "$(as "$1")sh -c 'toybox nc -w 5 $GW 8701 </dev/null | wc -c'" 30 | tr -d '\r ' | tail -1; }  # bytes received
put() { run "put-$1-$2" "$(as "$1")sh -c 'head -c $N /dev/zero | toybox nc -w 5 $GW 8702'" 30 >/dev/null; }
ok() { [ "$(get "$1" "$2")" = $N ]; }
stats() { run "stats-$1" 'dumpsys netstats' 60 | awk -v u="$2" '/mAppUidStatsMap/{s=1;next} s&&/Map/{s=0} s&&NF==5&&$1==u{print $2, $4}'; }
tc() { run "tc-$1" 'dumpsys connectivity trafficcontroller' 60; }
echo "gateway=$GW" >> "$L"
run help-netpolicy 'cmd netpolicy help' >/dev/null; run help-connectivity 'cmd connectivity help' >/dev/null
# two app uids that hold INTERNET, by package (the firewall check needs the name)
P=() U=()
for p in com.android.providers.downloads com.android.statementservice com.android.rkpdapp com.android.devicelockcontroller com.android.systemui com.android.htmlviewer; do
  u=$(dx "pm list packages -U $p" | grep -m1 -E "^package:$p uid:" | grep -o 'uid:[0-9]*' | cut -d: -f2)
  [ -n "$u" ] && [ "$u" -ge 10000 ] || continue; case " ${U[*]} " in *" $u "*) continue ;; esac
  dx "dumpsys package $p" 60 | grep -q 'android.permission.INTERNET: granted=true' || continue
  P+=("$p"); U+=("$u"); [ ${#U[@]} = 2 ] && break
done
echo "apps: ${P[*]} uids: ${U[*]}" >> "$L"
if [ ${#U[@]} -lt 2 ]; then
  for k in accounting internet-permission data-saver firewall; do res $k FAIL "no two app uids with INTERNET: ${U[*]}"; done
  kill $SRV 2>/dev/null; exit 0
fi
U1=${U[0]} U2=${U[1]}

# 1. accounting: both uids' rx/tx deltas in app_uid_stats_map cover N (headers on top, so N..1.5N)
declare -A B A
for u in $U1 $U2; do B[$u]=$(stats before $u); done
for u in $U1 $U2; do get $u acct >/dev/null; put $u acct; done
sleep 2
for u in $U1 $U2; do A[$u]=$(stats after $u); done
run poll 'dumpsys netstats --poll' 60 >/dev/null
run netstats-uid 'dumpsys netstats --uid' 60 > "$d/netstats-uid.txt"
run netstats-maps 'dumpsys netstats | sed -n "/BPF map content/,\$p"' 60 > "$d/netstats-maps.txt"
r=PASS m=""
for u in $U1 $U2; do
  read -r br bt <<< "${B[$u]:-0 0}"; read -r ar at <<< "${A[$u]:-0 0}"
  dr=$((ar - br)) dt=$((at - bt)); m="$m uid $u rx +$dr tx +$dt;"
  [ $dr -ge $N ] && [ $dr -le $((N * 3 / 2)) ] && [ $dt -ge $N ] && [ $dt -le $((N * 3 / 2)) ] || r=FAIL
  grep -q "uid=$u " "$d/netstats-uid.txt" || { r=FAIL; m="$m uid $u not in netstats --uid;"; }
done
res accounting $r "N=$N;$m stats_map lines: $(grep -c -E '^ *[0-9]+ [a-z0-9_]+ 0x' "$d/netstats-maps.txt")"

# 2. a uid whose permission entry lacks INTERNET gets EPERM from socket(2); an app with INTERNET does not
T0=$(tc perm)
NU=$(printf '%s\n' "$T0" | sed -n '/sUidPermissionMap/,/^ *s[A-Z]/p' | awk '$1 ~ /^[0-9]+$/ && $1 >= 10000 && $0 !~ /INTERNET/ {print $1; exit}')
if [ -n "$NU" ]; then
  o=$(run noperm-$NU "su $NU,$NU,3003 toybox nc -w 3 $GW 8701 </dev/null" 20 | tr -d '\r' | head -2 | tr '\n' ' ')
  case $o in *ermission*|*EPERM*|*'not permitted'*) r=PASS ;; *) r=FAIL ;; esac
  ok $U1 perm || r=FAIL
  res internet-permission $r "uid $NU: $o; uid $U1 fetch ok: $(ok $U1 perm2 && echo yes || echo no)"
else res internet-permission FAIL "no uid >= 10000 without INTERNET in sUidPermissionMap"; fi

# 3. data saver on a costly eth0: restrict-background rejects a uid off the allowlist, the allowlist
# lets it through, the penalty box rejects even with data saver off; system uids pass
run costly-on 'iptables -I bw_INPUT 1 -i eth0 -j bw_costly_shared && iptables -I bw_OUTPUT 1 -o eth0 -j bw_costly_shared && iptables -S bw_OUTPUT && iptables -S bw_costly_shared && iptables -S bw_penalty_box && iptables -S bw_happy_box && iptables -S bw_data_saver' >/dev/null
s() { ok "$@" && echo y || echo n; }
a0=$(s $U1 ds0)
run ds-on 'cmd netpolicy set restrict-background true; sleep 3; cmd netpolicy get restrict-background' >/dev/null
t1=$(tc ds-on | grep -m1 sDataSaverEnabledMap); a1=$(s $U1 ds1); sh1=$(s 2000 ds1)
run ds-allow "cmd netpolicy add restrict-background-whitelist $U1; sleep 3; cmd netpolicy list restrict-background-whitelist" >/dev/null
h1=$(tc ds-allow | grep -m1 -E "^ *$U1 .*HAPPY_BOX"); a2=$(s $U1 ds2); b2=$(s $U2 ds2)
run ds-off "cmd netpolicy remove restrict-background-whitelist $U1; cmd netpolicy set restrict-background false; sleep 3; cmd netpolicy add restrict-background-blacklist $U2; sleep 3" >/dev/null
p3=$(tc ds-deny | grep -m1 -E "^ *$U2 .*PENALTY_BOX"); t3=$(tc ds-off2 | grep -m1 sDataSaverEnabledMap); a3=$(s $U1 ds3); b3=$(s $U2 ds3)
run ds-undo "cmd netpolicy remove restrict-background-blacklist $U2; sleep 3" >/dev/null; b4=$(s $U2 ds4)
run costly-dump 'iptables -nvL bw_costly_shared; iptables -nvL bw_penalty_box; iptables -nvL bw_happy_box; iptables -nvL bw_data_saver' >/dev/null
run costly-off 'iptables -D bw_INPUT -i eth0 -j bw_costly_shared; iptables -D bw_OUTPUT -o eth0 -j bw_costly_shared' >/dev/null
got="$a0 $a1 $sh1 $a2 $b2 $a3 $b3 $b4"; want="y n y y n y n y"
r=PASS; [ "$got" = "$want" ] && [ -n "$t1" ] && [ -n "$h1" ] && [ -n "$p3" ] || r=FAIL
res data-saver $r "fetch ok [off, on, on uid 2000, allowlisted, other uid, off, denylisted, undone] = $got (want $want); map on: '$(echo $t1)'; off: '$(echo $t3)'; $U1: '$(echo $h1)'; $U2: '$(echo $p3)'"

# 4. per-app firewall: OEM_DENY_3 blocks one package's uid only, re-enabling restores it
f0=$(s $U1 fw0)
run fw-block "cmd connectivity set-chain3-enabled true; cmd connectivity set-package-networking-enabled false ${P[0]}; cmd connectivity get-package-networking-enabled ${P[0]}" >/dev/null
o1=$(tc fw-block | grep -m1 -E "^ *$U1 .*OEM_DENY_3"); f1=$(s $U1 fw1); g1=$(s $U2 fw1)
run fw-unblock "cmd connectivity set-package-networking-enabled true ${P[0]}; cmd connectivity set-chain3-enabled false" >/dev/null
f2=$(s $U1 fw2)
got="$f0 $f1 $g1 $f2"; want="y n y y"; r=PASS; [ "$got" = "$want" ] && [ -n "$o1" ] || r=FAIL
res firewall $r "fetch ok [before, ${P[0]} blocked, $U2 meanwhile, unblocked] = $got (want $want); rule: '$(echo $o1)'"

kill $SRV 2>/dev/null
exit 0
