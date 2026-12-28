"""Part 1: find which HMAC formula reproduces BoringCrypto's expected hash in the original libcrypto.
Part 2: write the HMAC of the module as it looks with 0xcc on every probed bcm site into a copy.
usage: fixhash.py sites.json WORKDIR   (WORKDIR has system.orig and vendor.orig; writes *.new, hmac.txt)
exit 1 if no formula variant matches."""
import hashlib, hmac, itertools, json, re, struct, sys
from elfutil import run, symmap

sites = json.load(open(sys.argv[1]))
W = sys.argv[2]
rep = []


def say(*a):
    s = " ".join(str(x) for x in a)
    print(s)
    rep.append(s)


def loads(b):
    phoff = struct.unpack_from("<Q", b, 0x20)[0]
    phes, phn = struct.unpack_from("<HH", b, 0x36)
    out = []
    for i in range(phn):
        t, fl, off, va, pa, fs, ms, al = struct.unpack_from("<IIQQQQQQ", b, phoff + i * phes)
        if t == 1:
            out.append((off, va, fs))
    return out


def v2o(ls, va):
    for off, v, fs in ls:
        if v <= va < v + fs:
            return va - v + off
    raise ValueError(hex(va))


def variants(b, text, ro, key_ro):
    le = lambda n: struct.pack("<Q", n)
    keys = {"zero64": bytes(64), "rodata@keyaddr": key_ro}
    msgs = {"le64(tl)+text+le64(rl)+ro": le(len(text)) + text + le(len(ro)) + ro,
            "text+ro": text + ro, "text": text, "le64(tl)+text": le(len(text)) + text}
    for (kn, k), (mn, m) in itertools.product(keys.items(), msgs.items()):
        yield kn, mn, hmac.new(k, m, hashlib.sha256).digest()


ok_all = True
for name, key in (("system", "/system/lib64/libcrypto.so"), ("vendor", "/vendor/lib64/libcrypto.so")):
    p = "%s/%s.orig" % (W, name)
    b = open(p, "rb").read()
    ls = loads(b)
    sm = symmap(p)
    lo, hi = sm["BORINGSSL_bcm_text_start"][0], sm["BORINGSSL_bcm_text_end"][0]
    rlo, rhi = sm["BORINGSSL_bcm_rodata_start"][0], sm["BORINGSSL_bcm_rodata_end"][0]
    a, s = sm["BORINGSSL_integrity_test"][:2]
    dis = run("objdump", "-d", "--no-show-raw-insn", "--start-address=%#x" % a, "--stop-address=%#x" % (a + s), p).splitlines()
    keyaddr = None
    for i, l in enumerate(dis):
        if re.search(r"mov\s+\$0x40,%edx", l):
            for j in range(i - 1, max(i - 6, 0), -1):
                m = re.search(r"lea\s+\S+,%rsi\s+#\s+([0-9a-f]+)", dis[j])
                if m:
                    keyaddr = int(m[1], 16)
            break
    say("== %s: text [%#x,%#x) rodata [%#x,%#x) key vaddr %s" % (key, lo, hi, rlo, rhi, hex(keyaddr) if keyaddr else None))
    text = b[v2o(ls, lo):v2o(ls, lo) + hi - lo]
    ro = b[v2o(ls, rlo):v2o(ls, rlo) + rhi - rlo]
    kro = b[v2o(ls, keyaddr):v2o(ls, keyaddr) + 64] if keyaddr else bytes(64)
    say("   key bytes at keyaddr:", kro.hex())
    hit = None
    for kn, mn, d in variants(b, text, ro, kro):
        i = b.find(d)
        say("   key=%s msg=%s -> %s  found in file at %s" % (kn, mn, d.hex(), hex(i) if i >= 0 else "no"))
        if i >= 0 and hit is None:
            hit = (kn, mn, i)
    if not hit:
        say("   NO VARIANT MATCHES")
        ok_all = False
        continue
    say("   MATCH: key=%s msg=%s, expected hash at file offset %#x (count in file: %d)" % (hit[0], hit[1], hit[2], b.count(b[hit[2]:hit[2] + 32])))
    # Part 2: hash of the module with int3 on every probed bcm site
    pb = bytearray(b)
    n = 0
    for va, off, fn, inb in sites[key]["sites"]:
        if inb:
            pb[off] = 0xCC
            n += 1
    t2 = bytes(pb[v2o(ls, lo):v2o(ls, lo) + hi - lo])
    r2 = bytes(pb[v2o(ls, rlo):v2o(ls, rlo) + rhi - rlo])
    d2 = [d for kn, mn, d in variants(b, t2, r2, kro) if (kn, mn) == hit[:2]][0]
    new = bytearray(b)
    new[hit[2]:hit[2] + 32] = d2
    open("%s/%s.new" % (W, name), "wb").write(bytes(new))
    say("   %d bcm sites set to 0xcc; new hash %s written at %#x -> %s.new" % (n, d2.hex(), hit[2], name))
open(W + "/hmac.txt", "w").write("\n".join(rep) + "\n")
sys.exit(0 if ok_all else 1)
