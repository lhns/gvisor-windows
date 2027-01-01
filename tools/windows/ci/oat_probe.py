#!/usr/bin/env python3
"""Probe (never merge): walk the compiled methods of ART oat files (x86_64).

Follows art/ at android-15.0.0_r36 (oat 254, same layout as 244):
runtime/oat/oat.h (OatHeader), runtime/oat/oat_quick_method_header.h,
runtime/oat/stack_map.h + libartbase/base/bit_memory_region.h (CodeInfo header
varints), dex2oat/linker/oat_writer.cc (layout), runtime/oat/oat_file.cc
(OatDexFile, OatClass). Usage: oat_probe.py FILE... (stdlib only, run with -I).
"""
import bisect
import struct
import sys

TRAMPS = ["jni_dlsym", "jni_dlsym_critical", "generic_jni", "imt_conflict",
          "resolution", "to_interp", "nterp"]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


class Elf:
    def __init__(self, b):
        if b[:4] != b"\x7fELF" or b[4] != 2:
            raise ValueError("not ELF64")
        (self.phoff, self.shoff) = struct.unpack_from("<QQ", b, 0x20)
        (phentsize, phnum, shentsize, shnum, shstrndx) = struct.unpack_from("<HHHHH", b, 0x36)
        self.loads = []
        for i in range(phnum):
            p = self.phoff + i * phentsize
            typ, _flags, off, va, _pa, fsz, msz = struct.unpack_from("<IIQQQQQ", b, p)
            if typ == 1:
                self.loads.append((va, off, fsz, msz, _flags))
        self.secs = []
        for i in range(shnum):
            s = self.shoff + i * shentsize
            name, typ, flags, addr, off, size, link = struct.unpack_from("<IIQQQQI", b, s)
            self.secs.append([name, typ, flags, addr, off, size, link])
        st = self.secs[shstrndx]
        for s in self.secs:
            n = b[st[4] + s[0]:b.index(b"\0", st[4] + s[0])]
            s[0] = n.decode("latin1")
        self.syms = {}
        for s in self.secs:
            if s[0] == ".dynsym":
                strs = self.secs[s[6]]
                for o in range(s[4], s[4] + s[5], 24):
                    nm, _info, _oth, _shn, val, sz = struct.unpack_from("<IBBHQQ", b, o)
                    if nm:
                        n = b[strs[4] + nm:b.index(b"\0", strs[4] + nm)].decode("latin1")
                        self.syms[n] = val

    def off(self, va):
        for lva, loff, fsz, _m, _f in self.loads:
            if lva <= va < lva + fsz:
                return loff + va - lva
        raise ValueError("vaddr %#x not in a PT_LOAD file range" % va)


class Bits:
    def __init__(self, b, o):
        self.b, self.pos = b, o * 8

    def read(self, n):
        v = 0
        for i in range(n):
            p = self.pos + i
            v |= ((self.b[p >> 3] >> (p & 7)) & 1) << i
        self.pos += n
        return v


def codeinfo_header(b, o):
    """The 7 CodeInfo header fields (flags, code_size, packed_frame_size, core/fp
    spill masks, dex registers, bit_table_flags): interleaved varints."""
    r = Bits(b, o)
    nib = r.read(28)
    out = []
    for i in range(7):
        x = (nib >> (4 * i)) & 15
        out.append(x if x <= 11 else r.read((x - 11) * 8))
    return out


def stats(v):
    if not v:
        return "-"
    s = sorted(v)
    return "min %d median %d max %d" % (s[0], s[len(s) // 2], s[-1])


def probe(path, out):
    b = open(path, "rb").read()
    p = lambda *a: out.append(" ".join(str(x) for x in a))
    p("== %s (%d bytes)" % (path, len(b)))
    e = Elf(b)
    same = all(va == off for va, off, _s, _m, _f in e.loads)
    p("PT_LOAD:", ", ".join("va %#x off %#x filesz %#x flags %d" % (va, off, fsz, fl) for va, off, fsz, _m, fl in e.loads))
    p("vaddr == file offset in every PT_LOAD:", same)
    for s in e.secs:
        if s[0] in (".rodata", ".text", ".bss", ".data.img.rel.ro", ".dynsym", ".gnu_debugdata", ".eh_frame", ".eh_frame_hdr", ".debug_frame"):
            p("section %-18s addr %#x off %#x size %#x" % (s[0], s[3], s[4], s[5]))
    need = ["oatdata", "oatexec", "oatlastword"]
    p("symbols:", ", ".join("%s=%#x" % (k, e.syms[k]) for k in sorted(e.syms) if k.startswith("oat")))
    if any(k not in e.syms for k in need):
        p("RESULT: no oatdata/oatexec/oatlastword")
        return
    oatdata, oatexec, lastword = (e.syms[k] for k in need)
    O = e.off(oatdata)
    if b[O:O + 4] != b"oat\n":
        p("RESULT: no oat magic at oatdata")
        return
    ver = b[O + 4:O + 8]
    f = struct.unpack_from("<15I", b, O + 8)
    (cksum, isa, isaf, ndex, odf_off, bcp_off, exec_off) = f[:7]
    tr = f[7:14]
    kv = f[14]
    p("OatHeader: version %r isa %d features %#x dex_count %d oat_dex_files %#x bcp_bss %#x executable_offset %#x kv_size %d"
      % (ver, isa, isaf, ndex, odf_off, bcp_off, exec_off, kv))
    p("executable_offset == oatexec-oatdata:", exec_off == oatexec - oatdata)
    rel = lambda r: e.off(oatdata + r)  # oat-relative offset -> file offset
    end = lastword + 4 - oatdata  # end of .text, oat-relative
    gaps = []  # (lo, hi) oat-relative: bytes that are not code
    pos = exec_off
    fail = None
    if any(tr):
        for k, t in enumerate(tr):
            tb = b[rel(t):rel(t) + 9]
            pad = b[rel(pos):rel(t)]
            ok = t == exec_off + 16 * (k + 1) and tb[:4] == b"\x65\xff\x24\x25" and tb[8] == 0xCC and set(pad) <= {0xFF}
            p("trampoline %-18s %#x bytes %s pad %d x %s %s" % (TRAMPS[k], t, tb.hex(), len(pad), sorted(set(pad)), "ok" if ok else "UNEXPECTED"))
            if not ok and fail is None:
                fail = (t, "trampoline %s layout" % TRAMPS[k])
            gaps.append((pos, t))
            pos = t + 9
    else:
        p("trampolines: none (not the primary boot oat)")
    starts, sizes = [], []
    nonzero_pad = zero_cio = 0
    while fail is None and pos < end:
        code = (pos + 4 + 15) & ~15
        hdr = code - 4
        if code >= end:
            fail = (pos, "tail after last method: %d bytes" % (end - pos))
            break
        pad = b[rel(pos):rel(hdr)]
        nz = sum(1 for x in pad if x)
        nonzero_pad += nz
        cio = u32(b, rel(hdr))
        if cio == 0:
            zero_cio += 1
            fail = (hdr, "code_info_offset 0")
            break
        ci = code - cio
        if not (0 < ci < exec_off):
            fail = (hdr, "CodeInfo at %#x outside .rodata (cio %#x)" % (ci, cio))
            break
        h = codeinfo_header(b, rel(ci))
        size = h[1]
        if size == 0 or code + size > end:
            fail = (code, "code_size %d (header %s)" % (size, h))
            break
        if nz and fail is None:
            p("nonzero padding before code %#x: %s" % (code, pad.hex()))
        gaps.append((pos, code))
        starts.append(code)
        sizes.append(size)
        pos = code + size
    closed = fail is None and pos == end
    p("chain: methods %d, closes exactly at oatlastword+4: %s, end %#x, last pos %#x" % (len(starts), closed, end, pos))
    if fail:
        p("chain FIRST FAILURE at oat %#x (file %#x): %s" % (fail[0], rel(fail[0]), fail[1]))
    p("nonzero padding bytes %d, zero code_info_offsets %d, code_size %s" % (nonzero_pad, zero_cio, stats(sizes)))
    gb = sum(h - l for l, h in gaps)
    p("gaps (data ranges the design adds): %d, %d bytes (%.2f%% of .text %d)" % (len(gaps), gb, 100.0 * gb / max(1, end - exec_off), end - exec_off))
    fstarts = [rel(s) for s in starts]
    if path.endswith("/boot.oat"):
        p("boot.oat: method start at file 0x131980:", 0x131980 in set(fstarts))
        i = bisect.bisect_right(fstarts, 0x131993)
        p("boot.oat: starts bracketing file 0x131993: %s .. %s" % (
            hex(fstarts[i - 1]) if i else "-", hex(fstarts[i]) if i < len(fstarts) else "-"))
    crosscheck(b, rel, odf_off, ndex, exec_off, set(starts), p)


def crosscheck(b, rel, odf_off, ndex, exec_off, starts, p):
    """OatClass code offsets vs the chain. Class counts are inferred from the layout:
    the class offset tables of all dex files are contiguous and the OatClasses follow."""
    try:
        o = rel(odf_off)
        tables = []
        for _ in range(ndex):
            n = u32(b, o)
            o += 4 + n + 8 + 4 + 20  # location, magic, checksum, sha1
            _dex_off, cls_off = struct.unpack_from("<II", b, o)
            o += 4 + 4 + 4 + 4 + 6 * 4  # dex off, class offsets, lookup table, layout sections, 6 bss mappings
            tables.append(cls_off)
        order = sorted(tables)
        entries = []
        lo_cls = None
        for i, t in enumerate(order):
            stop = order[i + 1] if i + 1 < len(order) else None
            q = t
            while True:
                if stop is not None and q >= stop:
                    break
                if stop is None and lo_cls is not None and q >= lo_cls:
                    break
                v = u32(b, rel(q))
                if v:
                    entries.append(v)
                    lo_cls = v if lo_cls is None else min(lo_cls, v)
                q += 4
        offs = set()
        types = [0, 0, 0]
        for c in entries:
            q = rel(c)
            _status, typ = struct.unpack_from("<HH", b, q)
            q += 4
            if typ > 2:
                raise ValueError("OatClass type %d at %#x" % (typ, c))
            types[typ] += 1
            if typ == 2:
                continue
            n = u32(b, q)
            q += 4
            if typ == 1:
                words = (n + 31) // 32
                bm = b[q:q + 4 * words]
                q += 4 * words
                cnt = sum(bin(x).count("1") for x in bm)
            else:
                cnt = n
            for k in range(cnt):
                v = u32(b, q + 4 * k)
                if v:
                    offs.add(v)
        p("cross-check: %d classes (all %d, some %d, none %d), %d distinct code offsets; equal to chain starts: %s; only in OatClass %d, only in chain %d"
          % (len(entries), types[0], types[1], types[2], len(offs), offs == starts, len(offs - starts), len(starts - offs)))
    except Exception as ex:  # optional check
        p("cross-check: not done (%s)" % ex)


def main():
    out = []
    for path in sys.argv[1:]:
        try:
            probe(path, out)
        except Exception as ex:
            out.append("== %s: ERROR %s" % (path, ex))
    print("\n".join(out))


if __name__ == "__main__":
    main()
