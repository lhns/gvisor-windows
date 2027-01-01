#!/usr/bin/env bash
# Experiment (net-published-port-dnat): probes nginx in container "web" of engine "eng".
tag=$1
ip=$(docker exec eng podman inspect -f '{{.NetworkSettings.IPAddress}}' web)
W='%{http_code} connect=%{time_connect} total=%{time_total}'
h() { curl -s -m 10 -o /dev/null -w "$W" "$1" 2>/dev/null; echo " rc=$?"; }
e() { docker exec eng curl -s -m 10 -o /dev/null -w "$W" "$1" 2>/dev/null; echo " rc=$?"; }
echo "$tag host 127.0.0.1:8080 (docker -p -> PREROUTING DNAT): $(h http://127.0.0.1:8080/)"
echo "$tag engine 127.0.0.1:8080 (OUTPUT DNAT): $(e http://127.0.0.1:8080/)"
echo "$tag engine 127.0.0.1:8081 (OUTPUT DNAT, 127.0.0.1-bound): $(e http://127.0.0.1:8081/)"
echo "$tag engine $ip:80 (direct, no DNAT): $(e http://$ip:80/)"
