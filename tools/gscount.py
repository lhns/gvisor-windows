# Counts %gs-prefixed instructions per ELF (libraries/executables and AOT .oat/.odex) under root/ and apex/.
import hashlib, json, os, re, subprocess, sys
from collections import Counter
from multiprocessing import Pool

tmp, outdir = sys.argv[1], sys.argv[2]
ROOTS = [(tmp + "/root", "root"), (tmp + "/apex", "apex")]
CMPLIKE = ("cmp", "test", "add", "sub", "inc", "dec", "and", "or", "xor", "adc", "sbb", "neg", "not")
HDR = re.compile(r"^[0-9a-f]+ <.*>:$")
OFF = re.compile(r"%gs:([^,]*(?:\([^)]*\))?)")
ARCH = re.compile(r"mov\w*\s+\$0x1001,%[er]?di")

def split_ops(s):
    out, d, cur = [], 0, ""
    for ch in s:
        if ch == "(": d += 1
        elif ch == ")": d -= 1
        if ch == "," and d == 0: out.append(cur); cur = ""
        else: cur += ch
    out.append(cur)
    return out

def is_aot(p):
    return p.endswith((".oat", ".odex")) or "/oat/" in p

def scan(job):
    p, rel = job
    forms = Counter(); offs = Counter(); n = 0; archset = 0; since = 99
    pr = subprocess.Popen(["objdump", "-d", "--no-show-raw-insn", "-w", p], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True, errors="replace")
    for l in pr.stdout:
        since += 1
        if "0x1001" in l and ARCH.search(l): since = 0
        if since < 8 and ("syscall" in l or "arch_prctl" in l): archset += 1; since = 99
        if "%gs:" not in l: continue
        parts = l.split("\t")
        ins = parts[-1].split("#")[0].strip() if len(parts) > 1 else l.split("#")[0].strip()
        sp = ins.split(None, 1)
        if len(sp) < 2: continue
        mn, ops = sp
        if "%gs:" not in ops: continue
        n += 1
        for m in OFF.finditer(ops): offs[m.group(1)] += 1
        o = split_ops(ops)
        if mn.startswith("mov") and not mn.startswith(("movs", "movz")) or mn.startswith(("movzb", "movzw", "movsl", "movsb", "movsw")):
            f = "store" if "%gs:" in o[-1] else "load"
        elif mn.startswith(CMPLIKE): f = "cmp_test_arith"
        else: f = "other:" + mn
        forms[f] += 1
    pr.wait()
    return dict(file=rel, size=os.path.getsize(p), n=n, forms=dict(forms), offs=offs.most_common(10),
                aot=is_aot(rel), arch_set_gs_candidates=archset)

jobs, seen, dups = [], {}, []
for base, tag in ROOTS:
    for dp, dn, fn in os.walk(base):
        for f in fn:
            p = os.path.join(dp, f)
            if os.path.islink(p) or not os.path.isfile(p): continue
            try:
                with open(p, "rb") as fh:
                    if fh.read(4) != b"\x7fELF": continue
                    fh.seek(18)
                    if fh.read(2) != b"\x3e\x00": continue  # x86_64 only
            except Exception: continue
            h = hashlib.sha1(open(p, "rb").read()).hexdigest()
            rel = os.path.relpath(p, tmp)
            if h in seen: dups.append((rel, seen[h])); continue
            seen[h] = rel
            jobs.append((p, rel))
jobs.sort(key=lambda j: -os.path.getsize(j[0]))
with Pool(4) as pool:
    rows = pool.map(scan, jobs, chunksize=1)
json.dump(rows, open(outdir + "/gs.json", "w"))
open(outdir + "/dups.txt", "w").write("\n".join("%s == %s" % d for d in dups))

def table(rs, title, lim=30):
    rs = sorted([r for r in rs if r["n"]], key=lambda r: -r["n"])
    t = ["### %s: %d files with sites, %d sites total" % (title, len(rs), sum(r["n"] for r in rs)), "",
         "| file | size | sites | forms | top offsets |", "|---|---|---|---|---|"]
    for r in rs[:lim]:
        t.append("| %s | %d | %d | %s | %s |" % (r["file"], r["size"], r["n"], ", ".join("%s=%d" % kv for kv in sorted(r["forms"].items(), key=lambda x: -x[1])),
                                              ", ".join("%s:%d" % (a, b) for a, b in r["offs"])))
    return "\n".join(t), rs

lib = [r for r in rows if not r["aot"]]; aot = [r for r in rows if r["aot"]]
out = ["# %%gs count (%d unique x86_64 ELFs scanned, %d duplicate files skipped)" % (len(rows), len(dups)), ""]
for rs, title in ((lib, "ELF libraries/executables"), (aot, "AOT (.oat/.odex)")):
    t, srt = table(rs, title)
    tot = sum(r["n"] for r in srt); top3 = sum(r["n"] for r in srt[:3])
    forms = Counter()
    for r in srt:
        for k, v in r["forms"].items(): forms[k] += v
    offs = Counter()
    for r in srt:
        for k, v in r["offs"]: offs[k] += v
    out += [t, "", "totals: %d sites; top-3 files hold %d (%.1f%%)" % (tot, top3, 100.0 * top3 / tot if tot else 0),
            "forms: " + ", ".join("%s=%d" % kv for kv in forms.most_common()),
            "top offsets (sum of per-file top-10): " + ", ".join("%s:%d" % kv for kv in offs.most_common(10)), ""]
out.append("### ARCH_SET_GS (mov $0x1001,%edi near syscall/arch_prctl) candidates")
for r in rows:
    if r["arch_set_gs_candidates"]: out.append("- %s: %d" % (r["file"], r["arch_set_gs_candidates"]))
out.append("\nJIT code is generated at run time and is not covered by this static count.")
open(outdir + "/report.md", "w").write("\n".join(out) + "\n")
