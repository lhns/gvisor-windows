import collections, math, sys
TEN={"python_wall","python_start","python_work","redis_wall","redis_get","redis_set","cpu_wall","cpu_loop","pgsteady_wall","pgsteady_in"}
WALL=lambda k:k.endswith("_wall")
d=collections.defaultdict(dict)
for f in sys.argv[1:]:
    for l in open(f):
        p,k,r=l.rstrip("\n").split("\t")
        if r!="NA": d[(f,p)][k]=float(r)
def g(v): return math.exp(sum(map(math.log,v))/len(v)) if v else float('nan')
for (f,p),m in d.items():
    t=[v for k,v in m.items() if k in TEN]; w=[v for k,v in m.items() if WALL(k)]
    print("%-10s %-32s n=%2d all %.3f  ten(n=%d) %.3f  wall(n=%d) %.3f  max %s %.2f"%(f[:6],p,len(m),g(list(m.values())),len(t),g(t),len(w),g(w),*max(m.items(),key=lambda x:x[1])))
