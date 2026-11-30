# pgready.sh with initdb and the server start timed apart (docs/results/3b-stage2-pg-start-fsync.md).
export PGDATA=/pgdata/data; rm -rf /pgdata/data; mkdir -p /pgdata /tmp/pgs; chown postgres /pgdata /tmp/pgs
pg() { gosu postgres "$@"; }
ready() { pg pg_ctl -D $PGDATA -l /tmp/pg.log -o "-c listen_addresses= -c unix_socket_directories=/tmp/pgs" start && i=0 && until pg_isready -q -h /tmp/pgs; do i=$((i+1)); [ $i -lt 600 ] || exit 1; sleep 0.1; done; }
s0=$(now)
timeit pg_initdb pg initdb -D $PGDATA -A trust
timeit pg_ready ready
echo "RESULT pgready_in $(span "$(now)" "$s0")"
pg pg_ctl -D $PGDATA stop -m fast >/dev/null 2>&1
