# ovh.py DIR A:B ... -> derived host overhead rows: per sample wall - in-container parts, median of 3, B/A
import glob, os, re, statistics, sys
d = sys.argv[1]; rows = {}
for f in glob.glob(os.path.join(d, "**", "speed-*.txt"), recursive=True):
    for l in open(f, encoding="utf-8", errors="replace"):
        m = re.match(r"SPEED (\S+) (\S+)((?: [\w.]+)+)$", l.strip())
        if m: rows.setdefault(m.group(1), {})[m.group(2)] = [None if x == "fail" else float(x) for x in m.group(3).split()]
D = {"python": ("python_wall", ["python_start", "python_work"]), "cpu": ("cpu_wall", ["cpu_loop"]),
     "pgsteady": ("pgsteady_wall", ["pgsteady_in"]), "node": ("node_wall", ["node_start", "node_loop"])}
def ov(l, k):
    w, parts = D[k]; r = rows[l]
    if w not in r or any(p not in r for p in parts): return None
    v = [r[w][i] - sum(r[p][i] for p in parts) for i in range(3)]
    return v
for p in sys.argv[2:]:
    a, b = p.split(":")
    for k in D:
        x, y = ov(a, k), ov(b, k)
        if x and y:
            print("%s\t%s_ovh\t%.4f\t%s\t%s" % (p, k, statistics.median(y) / statistics.median(x), " ".join("%.2f" % v for v in x), " ".join("%.2f" % v for v in y)))
