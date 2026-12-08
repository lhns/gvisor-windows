#!/bin/sh
# SQLite on the engine's host folder (docs/results/3zf-run-hotspot.md): runs in an alpine container with a named volume
# (on /var/lib/containers, the host folder) at /d. Usage: wal-check.sh <wal|delete> <concurrent|writer|check>
#  concurrent: 4 writer processes (100 one-row transactions each, every one its own sqlite3 process: open, write, close,
#    so the last close checkpoints and removes -wal and -shm again and again) and a reader; then a 2M-row transaction
#    killed with SIGKILL mid-way; prints RESULT lines.
#  writer: one-row transactions with an increasing number until killed (the engine is killed under it).
#  check: after the engine was killed hard and started again: integrity, and the writer's rows without a gap.
mode=$1 step=$2
apk add -q sqlite >/dev/null 2>&1 || { echo "RESULT apk fail"; exit 1; }
cd /d || exit 1
q() { sqlite3 -cmd '.timeout 60000' t.db "PRAGMA synchronous=NORMAL; $1"; }
case $step in
concurrent)
  rm -f t.db t.db-wal t.db-shm t.db-journal
  sqlite3 t.db "PRAGMA journal_mode=$mode; CREATE TABLE t(w INTEGER, i INTEGER);" >/dev/null
  echo "RESULT journal_mode $(sqlite3 t.db 'PRAGMA journal_mode;')"
  fails=0
  for w in 1 2 3 4; do
    ( for i in $(seq 1 100); do q "INSERT INTO t VALUES($w,$i);" >/dev/null || echo "FAILW $w $i"; done ) > w$w.log 2>&1 &
  done
  ( for k in $(seq 1 100); do q 'SELECT count(*) FROM t;' >/dev/null || echo FAILR; done ) > r.log 2>&1 &
  wait
  echo "RESULT failures $(cat w?.log r.log | grep -c FAIL)"
  echo "RESULT rows $(q 'SELECT count(*) FROM t WHERE w BETWEEN 1 AND 4;') of 400"
  sqlite3 t.db "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<50000000) INSERT INTO t SELECT 9, x FROM c;" >/dev/null 2>&1 &
  p=$!; sleep 1; kill -9 $p && echo "RESULT killed_txn running when killed"; wait $p 2>/dev/null
  echo "RESULT killed_txn_rows $(q 'SELECT count(*) FROM t WHERE w=9;') (0 or 50000000)"
  echo "RESULT integrity $(q 'PRAGMA integrity_check;')"
  echo "RESULT files $(ls t.db* | tr '\n' ' ')"
  ;;
writer)
  i=0; while :; do i=$((i+1)); q "INSERT INTO t VALUES(5,$i);" >/dev/null || echo "FAILW 5 $i"; done
  ;;
check)
  echo "RESULT files_after_kill $(ls t.db* | tr '\n' ' ')"
  echo "RESULT integrity_after_kill $(q 'PRAGMA integrity_check;')"
  echo "RESULT writer_rows $(q 'SELECT count(*), max(i) FROM t WHERE w=5;') (count|max: equal means no gap)"
  echo "RESULT rows_after_kill $(q 'SELECT count(*) FROM t WHERE w BETWEEN 1 AND 4;') of 400"
  q "INSERT INTO t VALUES(6,1);" >/dev/null && echo "RESULT write_after_kill ok"
  echo "RESULT journal_mode_after_kill $(sqlite3 t.db 'PRAGMA journal_mode;')"
  ;;
esac
