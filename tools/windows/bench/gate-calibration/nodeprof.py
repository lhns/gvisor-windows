# nodeprof.py DIR: per apps-<label> engine log, the winstub text PROFSTATS keys
import glob, os, re, sys
for f in sorted(glob.glob(os.path.join(sys.argv[1], "**", "apps-*", "logs", "engine-*.err"), recursive=True)):
    lab = re.search(r"apps-([^\/]+)", f).group(1)
    for l in open(f, encoding="utf-8", errors="replace"):
        if "PROFSTATS key winstub text" in l or "PROFSTATS key winstub event" in l:
            print(lab, l.strip())
