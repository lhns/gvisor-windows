# Prints the ranges of an ELF file's .text that no FDE of .eh_frame_hdr covers, as
# "vaddr_lo vaddr_hi file_offset" (hex), for textcmp.c. Assumes the usual encodings
# (table datarel|sdata4, FDE pointers pcrel|sdata4), as GNU ld writes them.
import struct
import sys

f = open(sys.argv[1], "rb").read()
shoff, = struct.unpack_from("<Q", f, 0x28)
shentsize, shnum, shstrndx = struct.unpack_from("<HHH", f, 0x3A)
secs = [struct.unpack_from("<IIQQQQ", f, shoff + i * shentsize) for i in range(shnum)]
strtab = secs[shstrndx][4]
name = lambda s: f[strtab + s[0]:f.index(b"\0", strtab + s[0])].decode()
S = {name(s): s for s in secs}
hdr, eh, text = S[".eh_frame_hdr"], S[".eh_frame"], S[".text"]
assert tuple(f[hdr[4] + 1:hdr[4] + 4]) == (0x1B, 0x03, 0x3B)
count, = struct.unpack_from("<I", f, hdr[4] + 8)
cover = []
for i in range(count):
    loc, fde = struct.unpack_from("<ii", f, hdr[4] + 12 + 8 * i)
    loc += hdr[3]
    length, = struct.unpack_from("<I", f, fde + hdr[3] - eh[3] + eh[4] + 12)
    cover.append((loc, loc + length))
cover.sort()
lo, end = text[3], text[3] + text[5]
for a, b in cover + [(end, end)]:
    if a > lo:
        hi = min(a, end)
        if hi > lo:
            print("%x %x %x" % (lo, hi, lo - text[3] + text[4]))
    lo = max(lo, b)
