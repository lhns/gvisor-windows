"""Per libcrypto copy: bcm range and the file offsets of every %fs: site (A input) -> sites.json.
usage: sites.py TEMPDIR OUT.json   (TEMPDIR has root/ and apex/ as extracted by the workflow)"""
import json, os, sys
from elfutil import is_elf, symmap, segments, va2off, fs_sites

tmp, outp = sys.argv[1:3]
res = {}
for base, prefix in ((tmp + "/root", ""), (tmp + "/apex", "/apex")):
    for dp, dn, fn in os.walk(base):
        for f in fn:
            p = os.path.join(dp, f)
            if f != "libcrypto.so" or os.path.islink(p) or not is_elf(p):
                continue
            key = prefix + "/" + os.path.relpath(p, base).replace(os.sep, "/")
            sm = symmap(p)
            if "BORINGSSL_bcm_text_start" not in sm:
                print("no bcm symbols:", key)
                continue
            lo, hi = sm["BORINGSSL_bcm_text_start"][0], sm["BORINGSSL_bcm_text_end"][0]
            segs = segments(p)
            sites = []
            for va, fnm, ins in fs_sites(p):
                off = va2off(segs, va)
                if off is None:
                    print("no file offset for", key, hex(va))
                    continue
                sites.append([va, off, fnm, lo <= va < hi])
            res[key] = {"file": p, "bcm": [lo, hi], "sites": sites}
            print(key, "bcm %#x-%#x" % (lo, hi), "sites", len(sites), "in bcm", sum(1 for s in sites if s[3]))
with open(outp, "w") as f:
    json.dump(res, f)
