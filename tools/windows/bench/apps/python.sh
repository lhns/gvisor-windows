# python:3.12-slim: start-up, sqlite insert of 200k rows, sha256 of 10 MB
cat >/tmp/w.py <<'PY'
import sqlite3, hashlib, os
c = sqlite3.connect("/tmp/t.db")
c.execute("create table t(a integer, b text)")
c.executemany("insert into t values (?, ?)", ((i, "row%d" % i) for i in range(200000)))
c.commit()
print(c.execute("select count(*) from t").fetchone())
print(hashlib.sha256(os.urandom(10 * 1024 * 1024)).hexdigest())
PY
timeit python_start timeout -s KILL 180 python -c pass
timeit python_work timeout -s KILL 180 python /tmp/w.py
