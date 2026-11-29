# postgres:16 on a volume: initdb + start until pg_isready, then stop; the host's wall time of the run is the "container start to pg_isready" number
export PGDATA=/pgdata/data; rm -rf /pgdata/data; mkdir -p /pgdata /tmp/pgs; chown postgres /pgdata /tmp/pgs
pg() { gosu postgres "$@"; }
start() { pg initdb -D $PGDATA -A trust && pg pg_ctl -D $PGDATA -l /tmp/pg.log -o "-c listen_addresses= -c unix_socket_directories=/tmp/pgs" start && i=0 && until pg_isready -q -h /tmp/pgs; do i=$((i+1)); [ $i -lt 600 ] || exit 1; sleep 0.1; done; }
timeit pgready_in start
pg pg_ctl -D $PGDATA stop -m fast >/dev/null 2>&1
