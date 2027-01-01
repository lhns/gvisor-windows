#!/usr/bin/env python3
"""Probe (never merge, probe-m6-bcount): list the x86-64 ELF files with an
executable PT_LOAD under ROOT (LIST, paths relative to ROOT) and decompress each
one's .gnu_debugdata (xz mini debug info) to SIDEDIR, timing it (MDI tsv: path,
sidecar, ns). Usage: bcount_list.py ROOT LIST MDI SIDEDIR (stdlib only, run with -I).
"""
import lzma
import os
import struct
import sys
import time


def exec_elf(b):
    if len(b) < 64 or b[:4] != b"\x7fELF" or b[4] != 2 or b[5] != 1:
        return False
    if struct.unpack_from("<H", b, 18)[0] != 62:
        return False
    phoff = struct.unpack_from("<Q", b, 0x20)[0]
    phentsize, phnum = struct.unpack_from("<HH", b, 0x36)
    for i in range(phnum):
        p = phoff + i * phentsize
        if p + 56 > len(b):
            return False
        typ, flags = struct.unpack_from("<II", b, p)
        fsz = struct.unpack_from("<Q", b, p + 32)[0]
        if typ == 1 and flags & 1 and fsz:
            return True
    return False


def debugdata(b):
    shoff = struct.unpack_from("<Q", b, 0x28)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", b, 0x3a)
    if not shoff or shstrndx >= shnum or shoff + shnum * shentsize > len(b):
        return None
    secs = [struct.unpack_from("<IIQQQQ", b, shoff + i * shentsize) for i in range(shnum)]
    stroff = secs[shstrndx][4]
    for name, _typ, _fl, _addr, off, size in secs:
        e = b.find(b"\0", stroff + name)
        if b[stroff + name:e] == b".gnu_debugdata":
            return b[off:off + size]
    return None


def main():
    root, lst, mdi, side = sys.argv[1:5]
    os.makedirs(side, exist_ok=True)
    paths, rows, total_ns, n = [], [], 0, 0
    for d, _dirs, files in os.walk(root):
        for fn in files:
            full = os.path.join(d, fn)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            try:
                with open(full, "rb") as f:
                    if f.read(4) != b"\x7fELF":
                        continue
                    b = f.read()
                b = b"\x7fELF" + b
            except OSError:
                continue
            if not exec_elf(b):
                continue
            rel = os.path.relpath(full, root)
            paths.append(rel)
            dd = debugdata(b)
            if dd is None:
                continue
            t = time.perf_counter_ns()
            try:
                out = lzma.decompress(dd)
            except lzma.LZMAError as e:
                print("xz failed: %s: %s" % (rel, e))
                continue
            ns = time.perf_counter_ns() - t
            sp = os.path.join(side, "%d.elf" % n)
            n += 1
            with open(sp, "wb") as f:
                f.write(out)
            rows.append("%s\t%s\t%d" % (rel, sp, ns))
            total_ns += ns
    paths.sort()
    with open(lst, "w") as f:
        f.write("\n".join(paths) + "\n")
    with open(mdi, "w") as f:
        f.write("\n".join(rows) + "\n")
    print("exec ELF files: %d, with .gnu_debugdata: %d, xz total %.1f ms" % (len(paths), len(rows), total_ns / 1e6))


main()
