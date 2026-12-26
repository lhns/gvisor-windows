#!/usr/bin/env python3
"""Emit a C program printing "NAME value" for every BC_/BR_/BINDER_ request in binder.h."""
import re, sys
ids = re.findall(r'^\s*((?:BC|BR|BINDER)_[A-Z0-9_]+)\s*=\s*_IO', open(sys.argv[1]).read(), re.M)
print('#include <stdio.h>\n#include <linux/android/binder.h>\nint main(void){')
for i in ids:
    print(f'printf("%s %u\\n", "{i}", (unsigned)({i}));')
print('return 0;}')
