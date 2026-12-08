# null.py DIR A:B [A:B ...] -> per key: slowdown of B over A (median of 3); rates inverted. Prints TSV key ratio
import glob, os, re, statistics, sys
d = sys.argv[1]
rows = {}
for f in glob.glob(os.path.join(d, "**", "speed-*.txt"), recursive=True):
    for l in open(f, encoding="utf-8", errors="replace"):
        m = re.match(r"SPEED (\S+) (\S+)((?: [\w.]+)+)$", l.strip())
        if m:
            rows.setdefault(m.group(1), {})[m.group(2)] = [None if x == "fail" else float(x) for x in m.group(3).split()]
RATE = {"pgbench_tps_ro", "pgbench_tps", "pgbench_tps_async", "fsync_fdatasync", "fsync_fsync", "redis_set", "redis_get"}
def med(v): return statistics.median(v) if v and len(v) >= 3 and None not in v else None
def flush(l, k):
    fl, c = rows[l].get("win_flush_ms") or [], rows[l].get(k) or []
    return med([1000.0 / c[i] / ((fl[2*i] + fl[2*i+1]) / 2) if c[i] and fl[2*i] and fl[2*i+1] else None for i in range(min(len(fl)//2, len(c)))])
for p in sys.argv[2:]:
    a, b = p.split(":")
    for k in sorted(set(rows[a]) & set(rows[b])):
        if k.startswith("win_flush") or k == "jshell_remote_timeout": continue
        if k in ("fsync_fdatasync", "fsync_fsync"):
            x, y = flush(a, k), flush(b, k); r = y / x if x and y else None; k = k + "/flush"
        else:
            x, y = med(rows[a][k]), med(rows[b][k])
            r = None if not x or not y else (x / y if k in RATE else y / x)
        print("%s\t%s\t%s" % (p, k, "%.4f" % r if r else "NA"))
