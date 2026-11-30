# pgready.sh again, last in the set: postgres start after the other apps, once the pull's writes have reached the disk
# (docs/results/3d-stage2-verdict.md); the host's wall time of the run is the steady "container start to pg_isready".
export PGDATA=/pgdata/data; rm -rf /pgdata/data; mkdir -p /pgdata /tmp/pgs; chown postgres /pgdata /tmp/pgs
pg() { gosu postgres "$@"; }
start() { pg initdb -D $PGDATA -A trust && pg pg_ctl -D $PGDATA -l /tmp/pg.log -o "-c listen_addresses= -c unix_socket_directories=/tmp/pgs" start && i=0 && until pg_isready -q -h /tmp/pgs; do i=$((i+1)); [ $i -lt 600 ] || exit 1; sleep 0.1; done; }
timeit pgsteady_in start
pg pg_ctl -D $PGDATA stop -m fast >/dev/null 2>&1
