# postgres:16, data in a volume (/pgdata): initdb + start until pg_isready, pgbench -i -s 5, then -c 4 -T 20 three ways
# (-S read-only, default TPC-B, TPC-B with synchronous_commit=off), and pg_test_fsync -s 2 where the image has it.
export PGDATA=/pgdata/data; rm -rf /pgdata/data /pgdata/fsync.tmp; mkdir -p /pgdata /tmp/pgs; chown postgres /pgdata /tmp/pgs
pg() { gosu postgres "$@"; }
start() { pg initdb -D $PGDATA -A trust && pg pg_ctl -D $PGDATA -l /tmp/pg.log -o "-c listen_addresses= -c unix_socket_directories=/tmp/pgs" start && i=0 && until pg_isready -q -h /tmp/pgs; do i=$((i+1)); [ $i -lt 600 ] || exit 1; sleep 0.1; done; }
timeit pg_start start
init() { pg pgbench -h /tmp/pgs -i -s 5 postgres; }
timeit pgbench_init init
tps() { n=$1; shift; if pg pgbench -h /tmp/pgs -c 4 -T 20 "$@" postgres >/tmp/o.$n 2>&1; then echo "RESULT $n $(sed -n 's/^tps = \([0-9.]*\).*/\1/p' /tmp/o.$n | tail -n 1)"; else echo "RESULT $n fail"; tail -n 5 /tmp/o.$n >&2; fi; }
tps pgbench_tps_ro -S
tps pgbench_tps
if pg psql -h /tmp/pgs -qc "ALTER SYSTEM SET synchronous_commit = off" -c "SELECT pg_reload_conf()" postgres >/dev/null; then tps pgbench_tps_async; else echo "RESULT pgbench_tps_async fail"; fi
pg pg_ctl -D $PGDATA stop -m fast >/dev/null 2>&1
fs=$(command -v pg_test_fsync || ls /usr/lib/postgresql/*/bin/pg_test_fsync 2>/dev/null | head -n 1)
if [ -n "$fs" ]; then
  if pg "$fs" -s 2 -f /pgdata/fsync.tmp >/tmp/o.fsync 2>&1; then awk '/ops\/sec/ && ($1=="fdatasync"||$1=="fsync"||$1=="open_datasync"||$1=="open_sync") && !seen[$1]++ { print "RESULT fsync_" $1 " " $2 }' /tmp/o.fsync; else echo "RESULT fsync_fdatasync fail"; tail -n 5 /tmp/o.fsync >&2; fi
else echo "DIAG pg_test_fsync not in the image"; fi
# 200 writes of 8 KiB, each durable (O_DSYNC), on the volume: seconds for 200, so ms per op is 5 x the value
timeit dd_dsync_200 dd if=/dev/zero of=/pgdata/dd.tmp bs=8k count=200 oflag=dsync
rm -f /pgdata/dd.tmp
