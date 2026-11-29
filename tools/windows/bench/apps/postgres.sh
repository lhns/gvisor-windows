# postgres:16: initdb + start until pg_isready, pgbench -i -s 5, pgbench -c 4 -T 20 (tps)
export PGDATA=/tmp/pgdata; mkdir -p $PGDATA /tmp/pgs; chown postgres $PGDATA /tmp/pgs
pg() { gosu postgres "$@"; }
start() { pg initdb -D $PGDATA -A trust && pg pg_ctl -D $PGDATA -l /tmp/pg.log -o "-c listen_addresses= -c unix_socket_directories=/tmp/pgs" start && i=0 && until pg_isready -q -h /tmp/pgs; do i=$((i+1)); [ $i -lt 600 ] || exit 1; sleep 0.1; done; }
timeit pg_start start
init() { pg pgbench -h /tmp/pgs -i -s 5 postgres; }
timeit pgbench_init init
if pg pgbench -h /tmp/pgs -c 4 -T 20 postgres >/tmp/o.tps 2>&1; then echo "RESULT pgbench_tps $(sed -n 's/^tps = \([0-9.]*\).*/\1/p' /tmp/o.tps | tail -n 1)"; else echo "RESULT pgbench_tps fail"; tail -n 5 /tmp/o.tps >&2; fi
pg pg_ctl -D $PGDATA stop -m fast >/dev/null 2>&1
