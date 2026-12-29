#!/bin/bash
# Network gate (ADR 0082): can a process reach the internet through netd's
# routing and DNS? net.sh CONTAINER DIR writes DIR/net-app.txt (each command,
# its uid, rc and output) and DIR/net-checks.txt (one line per fact).
# Fetches use toybox nc through bionic, so netd's FwmarkClient marks the socket.
# su's WHO is "uid,gid,groups": 3003 (inet) is needed to reach dnsproxyd, so
# a plain "su 10011" resolves nothing natively either. Never fails.
c=$1 d=$2; mkdir -p "$d"
APATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin
dx() { timeout "${2:-40}" docker exec -e PATH=$APATH "$c" /system/bin/sh -c "$1" 2>&1; }
A="$d/net-app.txt"; : > "$A"
run() {  # run LABEL CMD [TIMEOUT]: log the command, its rc and output
  local o rc; o=$(dx "$2" "${3:-40}"); rc=$?
  printf '## [%s] %s\n(rc=%s)\n%s\n' "$1" "$2" "$rc" "$o" >> "$A"
}
# an app that holds INTERNET (the downloads provider; a uid >= 10000)
U=$(dx 'pm list packages -U com.android.providers.downloads' | grep -m1 -o 'uid:[0-9]*' | cut -d: -f2)
run app-uid "pm list packages -U com.android.providers.downloads; dumpsys package com.android.providers.downloads | grep 'android.permission.INTERNET'"
H=connectivitycheck.gstatic.com
for w in "root:" "shell:su 2000,2000,3003 " "app:su ${U:-10011},${U:-10011},3003 "; do
  l=${w%%:*} p=${w#*:}
  run "$l-id" "${p}id"
  run "$l-fetch" "${p}sh -c 'printf \"GET /generate_204 HTTP/1.0\r\nHost: $H\r\n\r\n\" | toybox nc -w 5 $H 80' 2>&1 | head -3"
  run "$l-ping" "${p}ping -c1 -W2 $H 2>&1 | head -3"
done
run rules 'ip rule; ip -6 rule; ip route show table all | head -40'
run netd 'dumpsys netd 2>&1 | head -80' 60
run dnsresolver 'dumpsys dnsresolver 2>&1 | head -30' 60
run logcat 'logcat -d -b all 2>&1 | grep -E "RouteController|networkAddInterface|networkAddRoute|NetdNativeService|FwmarkServer" | head -60' 60
f() { grep -A3 "^## \[$1-fetch\]" "$A" | tr -d '\r' | grep -m1 -E '^(HTTP/|nc:)' || echo none; }
{
  echo "ip rule v4: $(dx 'ip rule' | grep -c lookup) rules, v6: $(dx 'ip -6 rule' | grep -c lookup) rules"
  dx 'dumpsys connectivity' 60 > "$d/.conn"
  grep -m1 'Active default network' "$d/.conn"
  echo "ethernet: $(grep -m1 -E 'NetworkAgentInfo.*Ethernet' "$d/.conn" | grep -oE 'CONNECTED|VALIDATED' | sort -u | tr '\n' ' ')"
  echo "fetch root: $(f root) | shell: $(f shell) | app $U: $(f app)"
  echo "netd route errors: $(dx 'logcat -d -b all' 60 | grep -E ' netd +: (networkAdd|networkRemove|networkSet).*ServiceSpecificException|RouteController.*[Ff]ail' | wc -l)"
} > "$d/net-checks.txt"
rm -f "$d/.conn"
exit 0
