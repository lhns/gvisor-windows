# redis:7: redis-benchmark -q -n 20000 -t set,get inside the container (requests per second)
redis-server --save "" --appendonly no --daemonize yes >/dev/null
i=0; until redis-cli ping >/dev/null 2>&1; do i=$((i+1)); [ $i -lt 300 ] || break; sleep 0.1; done
if redis-benchmark -q -n 20000 -t set,get >/tmp/o.rb 2>&1; then
  tr '\r' '\n' </tmp/o.rb | awk '/requests per second/ { sub(":", "", $1); print "RESULT redis_" tolower($1) " " $2 }' | awk '{ last[$2] = $0 } END { for (k in last) print last[k] }'
else echo "RESULT redis_set fail"; echo "RESULT redis_get fail"; tail -n 5 /tmp/o.rb >&2; fi
redis-cli shutdown nosave >/dev/null 2>&1
