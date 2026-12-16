#!/usr/bin/env bash
# Linux half of the appstart job of windows-profile (tools/windows/podman/appstart-run.ps1): the same app starts and the
# same in-guest healthcheck probe against an engine in Linux runsc (podman --url unix://$SOCK; the engine's container
# is $NAME for the in-guest probe). Usage: appstart-linux.sh LABEL OUTDIR. Lines "APPSTART <label> <name> <values>".
set -u
label=$1; out=$2; mkdir -p "$out"; res=$out/appstart-$label.txt; : >"$res"
P="podman --url unix://$SOCK"
NAME=${NAME:-podman-in-runsc}
alpine=mirror.gcr.io/library/alpine:3.20
ch='docker.io/clickhouse/clickhouse-server:24.8.14.39@sha256:1ffa82edee000a42c09313bd9f1293d94c570aee74babc1b3ca9983a35fa597b'
dn='mcr.microsoft.com/dotnet/samples:aspnetapp@sha256:2b829a1c64032e17d0fd4ba55d18d0553b7a1e0d0b740f1aa2df8d3021008db6'
emit() { echo "APPSTART $label $1 $2" | tee -a "$res"; }
now() { date +%s.%N; }
sub() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.3f", a - b }'; }
for i in $alpine $ch $dn; do $P pull -q "$i" >/dev/null </dev/null || echo "pull of $i failed"; done
# start_app STEP URL RUNARGS...: as Start-App in appstart-run.ps1.
start_app() {
  local step=$1 poll=$2; shift 2
  $P rm -f app poll >/dev/null 2>&1 </dev/null
  local t0; t0=$(now)
  $P run -d --name app "$@" >/dev/null </dev/null || { emit "${step}_run_to_up_s" 'fail(run)'; return; }
  $P run -d --name poll --network container:app $alpine sh -c "echo START \$(date +%s.%N); until wget -q -T 2 -O /dev/null '$poll'; do sleep 0.2; done; echo UP \$(date +%s.%N)" >/dev/null </dev/null
  timeout 600 $P wait poll >/dev/null </dev/null
  local up sa
  up=$($P logs poll 2>&1 </dev/null | sed -n 's/^UP \([0-9.]*\)$/\1/p')
  sa=$($P inspect app --format '{{.State.StartedAt.UnixNano}}' </dev/null)
  if [ -z "$up" ]; then emit "${step}_run_to_up_s" 'fail(no answer)'; else
    emit "${step}_run_to_up_s" "$(sub "$up" "$t0")"
    emit "${step}_start_to_up_s" "$(sub "$up" "$(awk -v n="$sa" 'BEGIN { printf "%.9f", n / 1e9 }')")"
  fi
}
stop_app() { $P rm -f -t 5 poll app >/dev/null 2>&1 </dev/null; }

start_app ch-cold 'http://127.0.0.1:8123/?query=SELECT%201' --ulimit nofile=262144:262144 "$ch"
$P exec app sh -c 'nproc; echo threads $(ls /proc/1/task | wc -l); echo maps $(wc -l < /proc/1/maps)' >"$out/appstart-$label-ch-proc.txt" 2>&1 </dev/null
t=""; for i in 1 2 3; do s=$(now); $P exec app clickhouse-client -q 'SELECT 1' >/dev/null 2>&1 </dev/null; t="$t $(sub "$(now)" "$s")"; done
emit ch_exec_client_s "$t"
stop_app
start_app ch-warm 'http://127.0.0.1:8123/?query=SELECT%201' --ulimit nofile=262144:262144 "$ch"; stop_app
for i in 1 2; do s=$(now); $P run --rm --entrypoint clickhouse "$ch" local --query 'SELECT 1' >/dev/null 2>&1 </dev/null; emit "ch_local${i}_s" "$(sub "$(now)" "$s")"; done
# How much of ClickHouse's text a started server touches (the size of lazy per-page patching): Rss of the executable's
# r-x mapping on the runner's own Docker, default config (its checksum check reads the whole text) and with the check off.
x=$(printf '<clickhouse><skip_binary_checksum_checks>true</skip_binary_checksum_checks></clickhouse>' | base64 -w0)
for v in default skip; do
  docker rm -f chstock >/dev/null 2>&1
  if [ $v = skip ]; then docker run -d --name chstock -e X=$x --entrypoint sh "$ch" -c 'printf %s $X | base64 -d > /etc/clickhouse-server/config.d/zz.xml; exec /entrypoint.sh' >/dev/null
  else docker run -d --name chstock "$ch" >/dev/null; fi
  for _ in $(seq 1 60); do docker exec chstock clickhouse-client -q 'SELECT 1' >/dev/null 2>&1 && break; sleep 1; done
  docker exec chstock clickhouse-client -q 'SELECT 1' >/dev/null 2>&1 && sleep 5
  docker exec chstock sh -c 'for p in /proc/[0-9]*; do awk -v p=${p#/proc/} -v c="$(tr "\0" " " < $p/cmdline | cut -c1-60)" '"'"'/^[0-9a-f]+-[0-9a-f]+ r-xp .*\/usr\/bin\/clickhouse/ { r = $1; m = 1 } m && /^Rss:/ { print "pid " p " [" c "] text " r ", rss " $2 " kB"; m = 0 }'"'"' $p/smaps 2>/dev/null; done' >"$out/appstart-$label-ch-text-$v.txt" 2>&1
  emit "ch_stock_text_rss_$v" "$(tr '\n' ';' <"$out/appstart-$label-ch-text-$v.txt")"
  docker rm -f chstock >/dev/null 2>&1
done
for i in 1 2 3; do start_app "dn-start$i" 'http://127.0.0.1:8080/' "$dn"; stop_app; done
start_app dn-wxoff 'http://127.0.0.1:8080/' -e DOTNET_EnableWriteXorExecute=0 "$dn"; stop_app

$P run -d --name hc --health-cmd true --health-interval disable $alpine sleep 1000000 >/dev/null </dev/null
$P healthcheck run hc >/dev/null 2>&1 </dev/null
for c in version:version inspect:"inspect hc" exec:"exec hc true" hcrun:"healthcheck run hc"; do
  t=""; for i in 1 2 3; do s=$(now); $P ${c#*:} >/dev/null 2>&1 </dev/null; t="$t $(sub "$(now)" "$s")"; done
  emit "api_${c%%:*}_s" "$t"
done
docker exec "$NAME" bash -c '
c=hc
st() { local a=${EPOCHREALTIME/./} name=$1; shift; "$@" >/dev/null 2>&1; local rc=$? b=${EPOCHREALTIME/./}; echo "GUEST $name $a $b $(( (b - a) / 1000 )) rc=$rc"; }
for ((i = 0; i < 10; i++)); do
  st true /bin/true
  st podman-version podman --version
  st inspect podman inspect --format "{{.State.Running}}" "$c"
  st hcrun podman healthcheck run "$c"
  a=${EPOCHREALTIME/./}; podman inspect --format "{{.State.Running}}" "$c" >/dev/null 2>&1; podman healthcheck run "$c" >/dev/null 2>&1; b=${EPOCHREALTIME/./}
  echo "GUEST probe $a $b $(( (b - a) / 1000 )) rc=0"
done' </dev/null >"$out/appstart-$label-guest.txt" 2>&1
awk '$1 == "GUEST" { v[$2] = v[$2] " " sprintf("%.3f", $5 / 1000) } END { for (k in v) print k v[k] }' "$out/appstart-$label-guest.txt" |
  while read -r k vals; do emit "guest_${k}_s" "$vals"; done
$P rm -f -t 0 hc >/dev/null 2>&1 </dev/null
