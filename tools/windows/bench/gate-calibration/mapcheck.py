# mapcheck.py SRC A:B ... -> for each pair, relabel A as base-native and B as native in a temp dir, run stage2-check --gate merge,
# print the rows that FAIL on a value (missing values are ignored: subset runs lack rows and the Linux column)
import os, re, shutil, subprocess, sys, glob, tempfile
SC = sys.argv[1]; src = sys.argv[2]
rows = {}
for f in glob.glob(os.path.join(src, "**", "speed-*.txt"), recursive=True):
    for l in open(f, encoding="utf-8", errors="replace"):
        m = re.match(r"SPEED (\S+) (.*)$", l.strip())
        if m: rows.setdefault(m.group(1), []).append(m.group(2))
for p in sys.argv[3:]:
    a, b = p.split(":")
    d = tempfile.mkdtemp(dir=".")
    for lab, new in ((a, "base-native"), (b, "native")):
        open(os.path.join(d, "speed-%s.txt" % new), "w").write("".join("SPEED %s %s\n" % (new, x) for x in rows[lab]))
    for f in glob.glob(os.path.join(src, "**", "speed-linux-*.txt"), recursive=True):
        shutil.copy(f, d)
    out = subprocess.run([sys.executable, "-I", SC, d, "--gate", "merge"], capture_output=True, text=True).stdout
    shutil.rmtree(d)
    sec = out.split("### Merge gate")[1].split("### Release")[0]
    fails = [l.split("|")[1].strip() + " " + l.split("|")[5].strip() for l in sec.splitlines() if l.startswith("| ") and "| native |" in l and l.rstrip().endswith("FAIL |") and "missing" not in l]
    ovh = [l.split("|")[1].strip()[:14] + " " + l.split("|")[5].strip() for l in sec.splitlines() if "| native |" in l and "overhead" in l]
    print("%-36s value FAILs: %s\n%38s ovh: %s" % (p, fails or "none", "", ovh))
