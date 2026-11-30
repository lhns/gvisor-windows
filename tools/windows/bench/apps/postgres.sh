# postgres:16, data in a volume (/pgdata): initdb + start until pg_isready, pgbench -i -s 5, then -c 4 -T 20 three ways
# (-S read-only, default TPC-B, TPC-B with synchronous_commit=off), and dd with O_DSYNC. pg_test_fsync is fsync.sh, its own entry of set.txt,
# so apps-run.ps1 can take a Windows flush set right before and after it.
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
# 200 writes of 8 KiB, each durable (O_DSYNC), on the volume: seconds for 200, so ms per op is 5 x the value
timeit dd_dsync_200 dd if=/dev/zero of=/pgdata/dd.tmp bs=8k count=200 oflag=dsync
rm -f /pgdata/dd.tmp
