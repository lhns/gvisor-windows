#!/bin/bash
# Network gate (ADR 0082): can an app uid connect out through netd's routing?
# net.sh CONTAINER DIR; writes DIR/net-app.txt (each command, uid, rc, output)
# and DIR/net-checks.txt (one line per fact). Never fails.
c=$1 d=$2; mkdir -p "$d"
APATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin
dx() { timeout "${2:-40}" docker exec -e PATH=$APATH "$c" /system/bin/sh -c "$1" 2>&1; }
A="$d/net-app.txt"; : > "$A"
run() {  # run LABEL CMD [TIMEOUT]: log the command, its rc and output
  local o rc; o=$(dx "$2" "${3:-40}"); rc=$?
  printf '## [%s] %s\n(rc=%s)\n%s\n' "$1" "$2" "$rc" "$o" >> "$A"; LAST=$o; LASTRC=$rc
}
run probe 'id; which su toybox wget curl nc ping; ls -l /system/bin/su /system/xbin/su; toybox --help 2>&1 | head -c 1500'
run pkgs 'pm list packages -U 2>&1 | head -40'
run perm 'dumpsys package com.android.settings 2>&1 | grep -E "INTERNET|userId=|appId=" | head'
U=$(dx 'dumpsys package com.android.settings | grep -m1 -o "userId=[0-9]*"' | cut -d= -f2)
U=${U:-1000}
URL=http://connectivitycheck.gstatic.com/generate_204
for w in "root:" "shell:su 2000 " "app$U:su $U "; do
  l=${w%%:*} p=${w#*:}
  run "$l-id" "${p}id"
  run "$l-wget" "${p}toybox wget -S -O - $URL 2>&1 | head -20"
  run "$l-wget-ip" "${p}toybox wget -S -O - http://142.250.80.3/generate_204 2>&1 | head -20"
  run "$l-ping-name" "${p}ping -c1 -W2 connectivitycheck.gstatic.com 2>&1 | head -5"
  run "$l-nc" "${p}sh -c 'printf \"GET /generate_204 HTTP/1.0\r\nHost: connectivitycheck.gstatic.com\r\n\r\n\" | toybox nc -w 5 connectivitycheck.gstatic.com 80' 2>&1 | head -5"
done
run dns 'getprop | grep -iE "dns|net\." ; dumpsys dnsresolver 2>&1 | head -60; dumpsys connectivity 2>&1 | grep -iE "dns|LinkProperties" | head -20' 60
for u in 10011 10065; do
  run "app$u-id" "su $u id"
  run "app$u-nc-ip" "su $u sh -c 'printf \"GET /generate_204 HTTP/1.0\r\nHost: connectivitycheck.gstatic.com\r\n\r\n\" | toybox nc -w 5 142.251.150.120 80' 2>&1 | head -3"
  run "app$u-nc-name" "su $u sh -c 'printf \"GET /generate_204 HTTP/1.0\r\nHost: connectivitycheck.gstatic.com\r\n\r\n\" | toybox nc -w 5 connectivitycheck.gstatic.com 80' 2>&1 | head -3"
  run "app$u-ping-ip" "su $u ping -c1 -W2 142.251.150.120 2>&1 | head -3"
done
run shell-nc-ip "su 2000 sh -c 'printf \"GET /generate_204 HTTP/1.0\r\nHost: connectivitycheck.gstatic.com\r\n\r\n\" | toybox nc -w 5 142.251.150.120 80' 2>&1 | head -3"
run root-nc-ip "sh -c 'printf \"GET /generate_204 HTTP/1.0\r\nHost: connectivitycheck.gstatic.com\r\n\r\n\" | toybox nc -w 5 142.251.150.120 80' 2>&1 | head -3"
run su-help 'su --help 2>&1 | head -20; cat /proc/self/status | grep -E "Groups|Cap"; su 10011 sh -c "grep -E \"Groups|Uid\" /proc/self/status"'
run ss 'ss -tne 2>&1 | head; cat /proc/net/tcp | head -5'
run rules 'ip rule; ip -6 rule; ip route show table all | head -40'
run netd 'dumpsys netd 2>&1 | head -80' 60
run logcat 'logcat -d -b all 2>&1 | grep -E "RouteController|networkAddInterface|networkAddRoute|Failed to|NetdNativeService|FwmarkServer" | head -60' 60
{
  echo "ip rule v4: $(dx 'ip rule' | wc -l) lines, v6: $(dx 'ip -6 rule' | wc -l) lines"
  echo "$(dx 'dumpsys connectivity' 60 | grep -m1 'Active default network')"
  echo "ethernet: $(dx 'dumpsys connectivity' 60 | grep -m1 -E 'NetworkAgentInfo.*ETHERNET' | grep -oE 'CONNECTED|VALIDATED' | sort -u | tr '\n' ' ')"
  echo "app fetch ($U): $(grep -A3 "^## \[app$U-wget\]" "$A" | grep -m1 -E 'HTTP/1\.[01] [0-9]+')"
  echo "netd RouteController errors: $(dx 'logcat -d -b all' 60 | grep -cE 'RouteController.*(Failed|failed|error)')"
} > "$d/net-checks.txt"
exit 0
