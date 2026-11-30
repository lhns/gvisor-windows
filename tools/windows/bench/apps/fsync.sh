# pg_test_fsync -s 2 on the volume, only its fdatasync and fsync lines (docs/results/3b-stage2-pg-start-fsync.md).
mkdir -p /pgdata; chown postgres /pgdata; rm -f /pgdata/fsync.tmp
fs=$(command -v pg_test_fsync || ls /usr/lib/postgresql/*/bin/pg_test_fsync 2>/dev/null | head -n 1)
if gosu postgres "$fs" -s 2 -f /pgdata/fsync.tmp >/tmp/o.fsync 2>&1; then awk '/ops\/sec/ && ($1=="fdatasync"||$1=="fsync") && !seen[$1]++ { print "RESULT fsync_" $1 " " $2 }' /tmp/o.fsync; else echo "RESULT fsync_fdatasync fail"; tail -n 5 /tmp/o.fsync >&2; fi
rm -f /pgdata/fsync.tmp
