# Diagnose why objdump found no %gs in .oat/.odex, then count with capstone.
import os, re, struct, subprocess, sys, json
from collections import Counter
from multiprocessing import Pool
import capstone
from capstone import x86_const as X

tmp, outdir = sys.argv[1], sys.argv[2]
def sh(*a):
    r = subprocess.run(a, capture_output=True, text=True, errors="replace")
    return r.stdout, r.stderr

files = []
for base in (tmp + "/root", tmp + "/apex"):
    for dp, dn, fn in os.walk(base):
        for f in fn:
            p = os.path.join(dp, f)
            if os.path.islink(p) or not os.path.isfile(p): continue
            if not (f.endswith((".oat", ".odex")) or "/oat/" in p): continue
            try:
                with open(p, "rb") as fh:
                    h = fh.read(20)
                if h[:4] != b"\x7fELF" or h[18:20] != b"\x3e\x00": continue
            except Exception: continue
            files.append(p)
files.sort(key=lambda p: -os.path.getsize(p))

def text_sections(p):
    d = open(p, "rb").read()
    shoff, = struct.unpack_from("<Q", d, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 0x3A)
    secs = []
    for i in range(shnum):
        n, ty, fl, addr, off, size = struct.unpack_from("<IIQQQQ", d, shoff + i * shentsize)
        secs.append((n, ty, fl, addr, off, size))
    stroff = secs[shstrndx][4]
    out = []
    for n, ty, fl, addr, off, size in secs:
        name = d[stroff + n: d.index(b"\0", stroff + n)].decode()
        if fl & 4 and ty == 1: out.append((name, addr, d[off:off + size]))
    return out

def count(p):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True; md.skipdata = True
    forms = Counter(); offs = Counter(); n = 0; total = 0; raw65 = 0
    for name, addr, code in text_sections(p):
        raw65 += code.count(b"\x65")
        for i in md.disasm(code, addr):
            total += 1
            if i.id == 0: continue
            if 0x65 not in i.prefix[:4] and True:
                pass
            seg = None
            for o in i.operands:
                if o.type == X.X86_OP_MEM and o.mem.segment == X.X86_REG_GS: seg = o
            if seg is None and i.prefix[1] != 0x65: continue
            n += 1
            m = i.mnemonic
            if m.startswith("mov") and seg is not None:
                ops = i.operands
                f = "store" if ops and ops[0].type == X.X86_OP_MEM and ops[0].mem.segment == X.X86_REG_GS else "load"
            elif m.startswith(("cmp", "test", "add", "sub", "inc", "dec", "and", "or", "xor", "adc", "sbb", "neg", "not")): f = "cmp_test_arith"
            else: f = "other:" + m
            forms[f] += 1
            if seg is not None:
                offs["%s:%#x(base=%s)" % ("gs", seg.mem.disp, "none" if seg.mem.base == 0 else i.reg_name(seg.mem.base))] += 1
    return dict(file=os.path.relpath(p, tmp), size=os.path.getsize(p), insns=total, n=n, raw65=raw65,
                forms=dict(forms), offs=offs.most_common(10))

out = ["# gs-oat", "", "## diagnostics"]
want = [p for p in files if p.endswith("boot-framework.oat") and "/system/" in p][:1] + \
       [p for p in files if p.endswith("services.odex")][:1] + \
       [p for p in files if "/apex/" in p and "boot" in os.path.basename(p) and p.endswith(".oat")][:1]
for p in want:
    out += ["", "### " + p, "```", sh("readelf", "-SW", p)[0]]
    dis, err = sh("objdump", "-d", "-j", ".text", "--no-show-raw-insn", p)
    L = dis.splitlines()
    gs = [l for l in L if "%gs:" in l]; gs2 = [l for l in L if re.search(r"\bgs\b", l)]
    out += ["objdump -d -j .text lines: %d; stderr: %s" % (len(L), err[:500]),
            "lines with %%gs: %d; lines matching word gs: %d" % (len(gs), len(gs2)), "first 5 %gs:"] + gs[:5] + ["first 5 gs word"] + gs2[:5] + ["first 5 lines"] + L[:5] + ["```"]
    out.append("")
rows = []
with Pool(4) as pool:
    rows = pool.map(count, files, chunksize=1)
json.dump(rows, open(outdir + "/gsoat.json", "w"))
tot = sum(r["n"] for r in rows)
out += ["## capstone count over %d AOT files" % len(files), "total %%gs insns: %d; total insns decoded: %d" % (tot, sum(r["insns"] for r in rows)), ""]
forms = Counter(); offs = Counter()
for r in rows:
    for k, v in r["forms"].items(): forms[k] += v
    for k, v in r["offs"]: offs[k] += v
out += ["forms: " + ", ".join("%s=%d" % kv for kv in forms.most_common()), "top offsets: " + ", ".join("%s:%d" % kv for kv in offs.most_common(15)), "",
        "| file | size | insns | gs insns | gs per 1k | raw 0x65 bytes | forms | top offsets |", "|---|---|---|---|---|---|---|---|"]
for r in sorted(rows, key=lambda r: -r["n"]):
    out.append("| %s | %d | %d | %d | %.2f | %d | %s | %s |" % (r["file"], r["size"], r["insns"], r["n"], 1000.0 * r["n"] / max(r["insns"], 1), r["raw65"],
               ", ".join("%s=%d" % kv for kv in r["forms"].items()), ", ".join("%s:%d" % kv for kv in r["offs"][:5])))
open(outdir + "/report.md", "w").write("\n".join(out) + "\n")
