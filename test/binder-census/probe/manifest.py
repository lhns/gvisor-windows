#!/usr/bin/env python3
"""Print 'name version' from an apex_manifest.pb (field 1 string, field 2 varint)."""
import sys
b = open(sys.argv[1], 'rb').read()
i, name, ver = 0, '', 0
def varint():
    global i
    v = s = 0
    while True:
        x = b[i]; i += 1; v |= (x & 0x7f) << s; s += 7
        if x < 0x80: return v
while i < len(b):
    key = varint(); f, t = key >> 3, key & 7
    if t == 0:
        v = varint()
        if f == 2: ver = v
    elif t == 2:
        n = varint(); s = b[i:i + n]; i += n
        if f == 1: name = s.decode()
    elif t == 5: i += 4
    elif t == 1: i += 8
    else: break
print(name, ver)
