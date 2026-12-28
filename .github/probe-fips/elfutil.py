"""Small ELF helpers around binutils (readelf/objdump/objcopy/xz)."""
import os, re, subprocess, tempfile


def run(*a):
    return subprocess.run(a, capture_output=True, text=True, errors="replace").stdout


def is_elf(p):
    try:
        with open(p, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def num(x):
    return int(x, 16) if x.lower().startswith("0x") else int(x)


def _parse_syms(txt):
    out = []
    for l in txt.splitlines():
        p = l.split()
        if len(p) >= 8 and re.fullmatch(r"\d+:", p[0]):
            try:
                out.append((int(p[1], 16), num(p[2]), p[3], p[4], p[7].split("@")[0]))
            except ValueError:
                pass
    return out


def symtab(path):
    """(addr, size, type, bind, name) from the file and its .gnu_debugdata mini symtab."""
    out = _parse_syms(run("readelf", "-sW", path))
    if "gnu_debugdata" in run("readelf", "-SW", path):
        d = tempfile.mkdtemp()
        subprocess.run(["objcopy", "-O", "binary", "--only-section=.gnu_debugdata", path, d + "/d.xz"], capture_output=True)
        with open(d + "/d.elf", "wb") as f:
            f.write(subprocess.run(["xz", "-dc", d + "/d.xz"], capture_output=True).stdout)
        out += _parse_syms(run("readelf", "-sW", d + "/d.elf"))
    return out


def symmap(path):
    m = {}
    for a, s, t, b, n in symtab(path):
        if n and n not in m:
            m[n] = (a, s, t, b)
    return m


SEG = re.compile(r"^\s*(LOAD|GNU_RELRO)\s+(0x\w+)\s+(0x\w+)\s+(0x\w+)\s+(0x\w+)\s+(0x\w+)\s+([RWE ]+?)\s+(0x\w+)\s*$")


def segments(path):
    """[(type, offset, vaddr, filesz, memsz, flags)]"""
    out = []
    for l in run("readelf", "-lW", path).splitlines():
        m = SEG.match(l)
        if m:
            out.append((m[1], int(m[2], 16), int(m[3], 16), int(m[5], 16), int(m[6], 16), m[7].strip()))
    return out


SECT = re.compile(r"\[\s*(\d+)\]\s+(\S+)\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+[0-9a-f]+\s+(\S*)")


def sections(path):
    """[(name, addr, off, size, flags)]"""
    out = []
    for l in run("readelf", "-SW", path).splitlines():
        m = SECT.search(l)
        if m and m[2] != "NULL":
            out.append((m[2], int(m[4], 16), int(m[5], 16), int(m[6], 16), m[7]))
    return out


def va2off(segs, va):
    for t, off, vaddr, filesz, memsz, fl in segs:
        if t == "LOAD" and vaddr <= va < vaddr + filesz:
            return va - vaddr + off
    return None


HDR = re.compile(r"^[0-9a-f]+ <(.*)>:$")
INS = re.compile(r"^\s*([0-9a-f]+):\s+(\S.*)$")


def fs_sites(path):
    """[(vaddr, function, instruction text)] for every %fs: instruction in .text."""
    out = []
    cur = None
    for l in run("objdump", "-d", "--no-show-raw-insn", "-j", ".text", "-w", path).splitlines():
        m = HDR.match(l)
        if m:
            cur = m[1]
            continue
        if "%fs:" in l:
            m = INS.match(l)
            if m:
                out.append((int(m[1], 16), cur, m[2].strip()))
    return out
