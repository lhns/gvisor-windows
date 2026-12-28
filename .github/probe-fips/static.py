"""B: static feasibility of rewriting BoringCrypto's integrity hash. Text report per libcrypto copy.
usage: static.py TEMPDIR OUTDIR KEY...   (KEY = in-container path, see sites.py)"""
import os, re, sys
from collections import Counter
from elfutil import run, symmap, segments, sections, va2off

tmp, outd = sys.argv[1:3]
os.makedirs(outd, exist_ok=True)
NAMES = ["BORINGSSL_bcm_text_start", "BORINGSSL_bcm_text_end", "BORINGSSL_bcm_rodata_start", "BORINGSSL_bcm_rodata_end",
         "BORINGSSL_bcm_text_hash", "BORINGSSL_integrity_test", "BORINGSSL_self_test"]


def path_of(key):
    return (tmp + "/apex/" + key[len("/apex/"):]) if key.startswith("/apex/") else tmp + "/root" + key


def in_seg(segs, va):
    return [(t, hex(v), hex(v + fs), fl) for t, o, v, fs, ms, fl in segs if v <= va < v + max(ms, fs)]


def in_sec(secs, va):
    return [n for n, a, o, s, fl in secs if a and a <= va < a + s]


def disasm(path, a, b):
    return run("objdump", "-d", "-w", "--no-show-raw-insn", "--start-address=%#x" % a, "--stop-address=%#x" % b, path)


def report(key, w):
    p = path_of(key)
    sm = symmap(p)
    segs, secs = segments(p), sections(p)
    w("=== %s (%s)" % (key, p))
    w("-- PT_LOAD / RELRO:")
    for s in segs:
        w("   %s off=%#x va=%#x filesz=%#x memsz=%#x flags=%s" % s)
    w("-- sections: " + ", ".join("%s@%#x+%#x[%s]" % (n, a, s, fl) for n, a, o, s, fl in secs if a))
    w("-- symbols:")
    for n in NAMES:
        if n in sm:
            a, s, t, b = sm[n]
            w("   %-28s va=%#x size=%d %s %s  sections=%s  segments=%s" % (n, a, s, t, b, in_sec(secs, a), in_seg(segs, a)))
        else:
            w("   %-28s absent" % n)
    ts, te = sm["BORINGSSL_bcm_text_start"][0], sm["BORINGSSL_bcm_text_end"][0]
    rs = sm.get("BORINGSSL_bcm_rodata_start", (None,))[0]
    re_ = sm.get("BORINGSSL_bcm_rodata_end", (None,))[0]
    h = sm.get("BORINGSSL_bcm_text_hash")
    ranges = [("bcm_text", ts, te)]
    if rs is not None:
        ranges.append(("bcm_rodata", rs, re_))
    if h:
        ranges.append(("hash", h[0], h[0] + max(h[1], 32)))
        w("-- hash in text range: %s; in rodata range: %s" % (ts <= h[0] < te, rs is not None and rs <= h[0] < re_))
        off = va2off(segs, h[0])
        w("   hash file offset %s, bytes: %s" % (hex(off) if off is not None else None,
          open(p, "rb").read()[off:off + 32].hex() if off is not None else "n/a"))
    w("-- dynamic: " + " | ".join(l.strip() for l in run("readelf", "-dW", p).splitlines() if re.search(r"TEXTREL|FLAGS|BIND_NOW|RELR|RELACOUNT", l)))
    w("-- relocations:")
    types = Counter()
    hits = []
    for l in run("readelf", "-rW", p).splitlines():
        m = re.match(r"^([0-9a-f]{8,16})\s+([0-9a-f]+)\s+(R_\w+)\s*(.*)$", l)
        if not m:
            continue
        types[m[3]] += 1
        o = int(m[1], 16)
        for nm, a, b in ranges:
            if a <= o < b:
                hits.append("%s %s %s %s" % (nm, m[1], m[3], m[4].strip()))
    w("   counts by type: %s" % dict(types))
    w("   relocations landing in bcm text/rodata/hash: %d" % len(hits))
    for x in hits[:60]:
        w("     " + x)
    # integrity test and its callees (direct calls, depth 3)
    byaddr = {}
    for n, (a, s, t, b) in sm.items():
        byaddr.setdefault(a, (n, s))
    w("-- BORINGSSL_integrity_test and callees (full disassembly in the .dis file)")
    dis = []
    seen = set()
    todo = [(sm["BORINGSSL_integrity_test"][0], 0)] if "BORINGSSL_integrity_test" in sm else []
    while todo:
        a, d = todo.pop(0)
        if a in seen or d > 3:
            continue
        seen.add(a)
        n, s = byaddr.get(a, ("sub_%x" % a, 0))
        s = s or 0x300
        txt = disasm(p, a, a + s)
        dis.append("##### %s %#x size %d depth %d\n%s" % (n, a, s, d, txt))
        for l in txt.splitlines():
            m = re.search(r"\bcall\s+([0-9a-f]+)\s+<([^>]*)>", l)
            if m and "@plt" not in m[2]:
                todo.append((int(m[1], 16), d + 1))
            elif m:
                w("   (depth %d, %s) plt call %s" % (d, n, m[2]))
    full = "\n".join(dis)
    with open(os.path.join(outd, key.strip("/").replace("/", "_") + ".dis"), "w") as f:
        f.write(full)
    for l in full.splitlines():
        if "BORINGSSL_" in l or "bcm" in l or re.search(r"\bcall\b", l):
            w("   " + l.strip()[:200])
    w("")


keys = sys.argv[3:]
for k in keys:
    lines = []
    try:
        report(k, lines.append)
    except Exception as e:
        lines.append("ERROR %r" % (e,))
    txt = "\n".join(lines)
    with open(os.path.join(outd, k.strip("/").replace("/", "_") + ".txt"), "w") as f:
        f.write(txt)
    print(txt)
