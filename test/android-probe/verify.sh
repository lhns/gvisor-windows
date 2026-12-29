#!/bin/bash
# ADR 0079 milestone 4: do netd's BPF programs do their job? verify.sh CONTAINER DIR
# writes DIR/verify.txt (one PASS/FAIL line per check), DIR/verify-log.txt (every
# command, its rc and output) and DIR/verify-logcat.txt. Traffic goes to a listener on
# the docker bridge gateway (netd neither counts nor filters loopback): port 8701 sends
# N bytes, 8702 reads N. Checks: per-uid accounting (app_uid_stats_map deltas, netstats),
# INTERNET permission (socket create hook), per-app firewall (OEM_DENY_3) and background
# chain (cgroup skb), data saver (xt_bpf allow/deny lists on a costly eth0, simulated as
# BandwidthController does it minus its quota2 rule). Run it last: it toggles netd state (undone at the end;
# natively system_server may restart). Never fails.
c=$1 d=$2; mkdir -p "$d"
APATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin
L="$d/verify-log.txt" V="$d/verify.txt"; : > "$L"; : > "$V"
N=262144 CHECKS="accounting internet-permission firewall background-chain data-saver data-saver-map"
dx() { timeout "${2:-40}" docker exec -e PATH=$APATH "$c" /system/bin/sh -c "$1" 2>&1; }
run() {  # run LABEL CMD [TIMEOUT]: log and print the output
  local o rc; o=$(dx "$2" "${3:-40}"); rc=$?
  printf '## [%s] %s (system_server %s)\n(rc=%s)\n%s\n' "$1" "$2" "$(dx 'pidof system_server' 10)" "$rc" "$o" >> "$L"; printf '%s' "$o"
}
res() { echo "$1: $2 ($3)" | tee -a "$V"; }
allfail() { for k in $CHECKS; do res $k FAIL "$1"; done; exit 0; }
[ "$(dx 'getprop sys.boot_completed' 20 | tr -d '\r')" = 1 ] || allfail "not booted"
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
SRV=$!; trap 'kill $SRV 2>/dev/null' EXIT; sleep 1
as() { [ "$1" = 0 ] || echo "su $1,$1,3003 "; }  # prefix that runs as uid $1
get() { run "get-$1-$2" "$(as "$1")sh -c 'toybox nc -w 5 $GW 8701 </dev/null | wc -c'" 30 | tr -d '\r ' | tail -1; }  # bytes received
put() { run "put-$1-$2" "$(as "$1")sh -c 'head -c $N /dev/zero | toybox nc -w 5 $GW 8702'" 30 >/dev/null; }
ok() { [ "$(get "$1" "$2")" = $N ]; }
s() { ok "$@" && echo y || echo n; }
stats() { run "stats-$1" 'dumpsys netstats' 60 | awk -v u="$2" '/mAppUidStatsMap/{s=1;next} s&&/Map/{s=0} s&&NF==5&&$1==u{print $2, $4}'; }
tc() { run "tc-$1" 'dumpsys connectivity trafficcontroller' 60; }
owner() { printf '%s\n' "$1" | sed -n '/sUidOwnerMap/,/sUidPermissionMap/p' | grep -m1 -E "^ *$2 "; }
waitfor() {  # waitfor LABEL UID REGEXP: until uid's sUidOwnerMap line matches (or 'map:REGEXP' for any line), 30 s at most
  local i t m
  for i in 1 2 3 4 5 6; do
    t=$(tc "$1-$i")
    case $3 in map:*) m=$(printf '%s\n' "$t" | grep -m1 -E "${3#map:}") ;; *) m=$(owner "$t" "$2" | grep -E "$3") ;; esac
    [ -n "$m" ] && { echo "$m" | sed 's/^ *//'; return 0; }
    sleep 4
  done; return 1
}
echo "gateway=$GW" >> "$L"
run help-netpolicy 'cmd netpolicy help' >/dev/null; run help-connectivity 'cmd connectivity help' >/dev/null
T0=$(tc start); WL=$(run whitelist0 'cmd netpolicy list restrict-background-whitelist; cmd netpolicy list restrict-background-blacklist')
echo "root fetch: $(get 0 root) bytes" >> "$L"
# Android 15 enables FIREWALL_CHAIN_BACKGROUND: only uids with BACKGROUND_MATCH have network. Pick two
# app uids that hold INTERNET and whose owner entry is exactly that bit (no data saver or OEM bits),
# and one with INTERNET and no entry at all (blocked in the background) for check 3.
PK=$(dx 'pm list packages -U' 60 | tr -d '\r')
pkg() { printf '%s\n' "$PK" | grep -m1 -E " uid:$1(,|$)" | sed 's/^package://; s/ uid:.*//'; }
inet() { dx "dumpsys package $1" 60 | grep -q 'android.permission.INTERNET: granted=true'; }
P=() U=() BP="" BU=""
for u in $(printf '%s\n' "$T0" | sed -n '/sUidOwnerMap/,/sUidPermissionMap/p' | awk '$1 >= 10000 && $1 < 20000 && $2 == "BACKGROUND_MATCH" && NF == 2 {print $1}'); do
  p=$(pkg $u); [ -n "$p" ] && inet "$p" || continue
  printf '%s\n' "$WL" | grep -qw "$u" && { echo "skip $p $u: on a data saver list" >> "$L"; continue; }
  ok "$u" pick || { echo "skip $p $u: baseline fetch failed" >> "$L"; continue; }
  P+=("$p"); U+=("$u"); [ ${#U[@]} = 2 ] && break
done
for u in $(printf '%s\n' "$PK" | grep -o 'uid:[0-9]*' | cut -d: -f2 | sort -un); do
  [ "$u" -ge 10000 ] && [ -z "$(owner "$T0" "$u")" ] || continue
  p=$(pkg $u); inet "$p" && { BP=$p BU=$u; break; }
done
echo "apps: ${P[*]} uids: ${U[*]}; background-blocked: $BP $BU" >> "$L"
[ ${#U[@]} = 2 ] || allfail "no two app uids with INTERNET and only BACKGROUND_MATCH that can fetch: ${U[*]}"
U1=${U[0]} U2=${U[1]}

# 1. accounting: both uids' rx/tx deltas in app_uid_stats_map cover N (headers on top: N..1.5N)
declare -A B A
for u in $U1 $U2; do B[$u]=$(stats before $u); done
for u in $U1 $U2; do get $u acct >/dev/null; put $u acct; done
sleep 2
for u in $U1 $U2; do A[$u]=$(stats after $u); done
run netstats-maps 'dumpsys netstats | sed -n "/BPF map content/,\$p"' 60 > "$d/netstats-maps.txt"
run poll 'dumpsys netstats --poll' 60 >/dev/null
run netstats-uid 'dumpsys netstats --uid' 60 > "$d/netstats-uid.txt"
r=PASS m=""
for u in $U1 $U2; do
  read -r br bt <<< "${B[$u]:-0 0}"; read -r ar at <<< "${A[$u]:-0 0}"
  dr=$((ar - br)) dt=$((at - bt)); m="$m uid $u rx +$dr tx +$dt (stats_map: $(awk -v u=$u 'NF == 9 && $4 == u {r += $6; t += $8} END {print r + 0, t + 0}' "$d/netstats-maps.txt"));"
  [ $dr -ge $N ] && [ $dr -le $((N * 3 / 2)) ] && [ $dt -ge $N ] && [ $dt -le $((N * 3 / 2)) ] || r=FAIL
  grep -q "uid=$u " "$d/netstats-uid.txt" || { r=FAIL; m="$m uid $u not in netstats --uid;"; }
done
res accounting $r "N=$N;$m stats_map A/B lines: $(awk 'NF == 9 && $3 ~ /^0x/' "$d/netstats-maps.txt" | wc -l)"

# 2. a uid whose permission entry lacks INTERNET gets EPERM from socket(2)
NU=$(printf '%s\n' "$T0" | sed -n '/sUidPermissionMap/,/sIngressDiscardMap/p' | awk '$1 ~ /^[0-9]+$/ && $1 >= 10000 && $0 !~ /INTERNET/ {print $1; exit}')
if [ -n "$NU" ]; then
  o=$(run noperm-$NU "su $NU,$NU,3003 toybox nc -w 3 $GW 8701 </dev/null" 20 | tr -d '\r' | head -2 | tr '\n' ' ')
  case $o in *'not permitted'*|*EPERM*) r=PASS ;; *) r=FAIL ;; esac
  res internet-permission $r "uid $NU: '$o'; uid $U1 fetch ok: $(s $U1 perm)"
else res internet-permission FAIL "no uid >= 10000 without INTERNET in sUidPermissionMap"; fi

# 3. per-app firewall: OEM_DENY_3 blocks one package's uid only; re-enabling restores it
f0=$(s $U1 fw0)
run fw-block "cmd connectivity set-chain3-enabled true; cmd connectivity set-package-networking-enabled false ${P[0]}; cmd connectivity get-package-networking-enabled ${P[0]}" >/dev/null
o1=$(waitfor fw-block $U1 OEM_DENY_3); f1=$(s $U1 fw1); g1=$(s $U2 fw1)
run fw-unblock "cmd connectivity set-package-networking-enabled true ${P[0]}; cmd connectivity set-chain3-enabled false; cmd connectivity get-chain3-enabled" >/dev/null
f2=$(s $U1 fw2)
got="$f0 $f1 $g1 $f2"; want="y n y y"; r=PASS; [ "$got" = "$want" ] && [ -n "$o1" ] || r=FAIL
res firewall $r "fetch ok [before, ${P[0]} blocked, uid $U2 meanwhile, unblocked] = $got (want $want); rule: '$o1'"

# 4. background chain: a uid without BACKGROUND_MATCH is dropped; the allow bit lets it through
if [ -n "$BU" ]; then
  k0=$(s $BU bg0)
  run bg-allow "cmd connectivity set-background-networking-enabled-for-uid $BU true" >/dev/null
  k1m=$(waitfor bg-allow $BU BACKGROUND_MATCH); k1=$(s $BU bg1)
  run bg-undo "cmd connectivity set-background-networking-enabled-for-uid $BU false" >/dev/null
  k2=$(s $BU bg2)
  got="$k0 $k1 $k2"; want="n y n"; r=PASS; [ "$got" = "$want" ] && [ -n "$k1m" ] || r=FAIL
  res background-chain $r "$BP uid $BU fetch ok [no entry, allow bit, removed] = $got (want $want); rule: '$k1m'"
else res background-chain FAIL "no app uid with INTERNET and no owner entry"; fi

# 5. data saver's packet path on a costly eth0: with bw_data_saver rejecting (what netd's
# bandwidthEnableDataSaver does) a uid off the allowlist is rejected and system uids pass, the
# allowlist (HAPPY_BOX, xt_bpf allowlist program) lets it through, and the penalty box
# (PENALTY_BOX, xt_bpf denylist program) rejects with data saver off. The policy toggle itself is
# check 6: toggling restrict-background crashes the network stack and with it system_server.
IPT='iptables -w 10'
bw() { run "bw-$1" "for t in filter raw mangle; do $IPT -t \$t -S | grep -q -- '-N bw_' && $IPT -t \$t -nvxL | sed -n '/^Chain bw_/,/^\$/p'; done" 30 >/dev/null; }
costly() { run "costly-$1" "for x in 'bw_INPUT -i eth0' 'bw_OUTPUT -o eth0'; do $IPT -D \$x -j bw_costly_shared 2>/dev/null; $IPT -I \$x -j bw_costly_shared || echo FAILED; done; $IPT -S bw_OUTPUT" >/dev/null; }
costly 0; a0=$(s $U1 ds0)
run ds-on "$IPT -R bw_data_saver 1 -j REJECT --reject-with icmp-port-unreachable; $IPT -S bw_data_saver" >/dev/null
a1=$(s $U1 ds1); sh1=$(s 2000 ds1)
run ds-allow "cmd netpolicy add restrict-background-whitelist $U1; cmd netpolicy list restrict-background-whitelist" >/dev/null
h1=$(waitfor ds-allow $U1 HAPPY_BOX); a2=$(s $U1 ds2); b2=$(s $U2 ds2)
bw on
run ds-off "cmd netpolicy remove restrict-background-whitelist $U1; $IPT -R bw_data_saver 1 -j RETURN; $IPT -S bw_data_saver" >/dev/null
run ds-deny "cmd netpolicy add restrict-background-blacklist $U2; cmd netpolicy list restrict-background-blacklist" >/dev/null
p3=$(waitfor ds-deny $U2 PENALTY_BOX); a3=$(s $U1 ds3); b3=$(s $U2 ds3)
bw deny
run ds-undo "cmd netpolicy remove restrict-background-blacklist $U2" >/dev/null
for i in 1 2 3 4 5; do b4=$(s $U2 ds4-$i); [ $b4 = y ] && break; sleep 4; done
run costly-off "$IPT -D bw_INPUT -i eth0 -j bw_costly_shared; $IPT -D bw_OUTPUT -o eth0 -j bw_costly_shared" >/dev/null
got="$a0 $a1 $sh1 $a2 $b2 $a3 $b3 $b4"; want="y n y y n y n y"
r=PASS; [ "$got" = "$want" ] && [ -n "$h1" ] && [ -n "$p3" ] || r=FAIL
res data-saver $r "fetch ok [off, on, on uid 2000, $U1 allowlisted, $U2 then, off, $U2 denylisted, undone] = $got (want $want); '$h1'; '$p3'"

# 6. the data saver toggle: restrict-background sets data_saver_enabled_map (system_server writes it
# through bpffs). Natively the toggle crashes the network stack (Tethering's USB stop), system_server
# restarts once and comes back with the map set. Last: the restart may not come back.
SS=$(dx 'pidof system_server' 10); RS=""
settle() {  # settle LABEL: same system_server pid 5 s apart, netpolicy answers, root can fetch (2 min at most)
  local i p q
  for i in $(seq 1 15); do
    p=$(dx 'pidof system_server' 10); sleep 5; q=$(dx 'pidof system_server' 10)
    [ -n "$p" ] && [ "$p" = "$q" ] && dx 'cmd netpolicy get restrict-background' 20 | grep -q 'Restrict background' && [ "$(get 0 "settle-$1-$i")" = $N ] && break
  done
  [ "$q" = "$SS" ] || { RS="$RS $1:$q"; SS=$q; }
}
run dt-on 'cmd netpolicy set restrict-background true; cmd netpolicy get restrict-background' >/dev/null
settle on; t1=$(waitfor dt-on 0 'map:sDataSaverEnabledMap: true')
run dt-off 'cmd netpolicy set restrict-background false; cmd netpolicy get restrict-background' >/dev/null
settle off; t3=$(waitfor dt-off 0 'map:sDataSaverEnabledMap: false')
r=PASS; [ -n "$t1" ] && [ -n "$t3" ] && [ -n "$SS" ] || r=FAIL
res data-saver-map $r "on: '$t1'; off: '$t3'; system_server restarts:${RS:- none}; now: ${SS:-none}"

dx 'logcat -d -b all' 120 > "$d/verify-logcat.txt"
exit 0
