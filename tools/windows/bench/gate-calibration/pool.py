# pool.py TSV... -> per key: n, min, max, worst slowdown, bound = max(1.10, 1+2*(worst-1)) rounded up to .05
import collections, math, sys
d = collections.defaultdict(list)
for f in sys.argv[1:]:
    for l in open(f):
        p, k, r = l.rstrip("\n").split("\t")
        if r != "NA": d[k].append(float(r))
for k, v in sorted(d.items()):
    w = max(max(v), 1 / min(v)); b = max(1.10, math.ceil((1 + 2 * (w - 1)) * 20 - 1e-9) / 20)
    print("%-24s n=%2d min %.3f max %.3f worst-either-way %.3f bound %.2f%s" % (k, len(v), min(v), max(v), w, b, "  (too noisy)" if b > 1.5 else ""))
