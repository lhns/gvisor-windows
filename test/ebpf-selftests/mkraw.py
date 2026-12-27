#!/usr/bin/env python3
"""Builds the raw-table dumper source from test_verifier.c of the kernel tree.

usage: mkraw.py <tools/testing/selftests/bpf> <out dir> <verifier file>...

Writes <out>/raw_dump.c (a patched copy of test_verifier.c) and
<out>/verifier/tests.h (the listed tables only, each after a marker entry
that names the file). Every anchor must match exactly once: a different
kernel tree fails here instead of dumping something else.
"""
import os
import sys

sel, out, files = sys.argv[1], sys.argv[2], sys.argv[3:]
here = os.path.dirname(os.path.abspath(__file__))
src = open(os.path.join(sel, "test_verifier.c")).read()


def once(s, anchor):
    if s.count(anchor) != 1:
        sys.exit("anchor %r found %d times" % (anchor, s.count(anchor)))
    return s.index(anchor)


# 1. drop set_admin() (needs cap helpers)
a = once(src, "static int set_admin(bool admin)")
b = once(src, "static int do_prog_test_run(")
src = src[:a] + src[b:]
# 2. drop is_admin(), test_as_unpriv(), do_test(), main()
a = once(src, "static bool is_admin(void)")
src = src[:a]
# 3. the hook, in front of the load, and the record helpers after tests[]
anchor = "\topts.log_buf = bpf_vlog;\n"
a = once(src, anchor)
src = src[:a] + ("\tdump_case(test, prog_type, prog, prog_len, pflags,\n"
                 "\t\t  opts.expected_attach_type, map_fds);\n"
                 "\tgoto close_fds;\n") + src[a:]
anchor = "static int probe_filter_length("
a = once(src, anchor)
src = src[:a] + open(os.path.join(here, "raw_hooks.inc")).read() + "\n" + src[a:]
src += "\n" + open(os.path.join(here, "raw_main.inc")).read()
os.makedirs(os.path.join(out, "verifier"), exist_ok=True)
open(os.path.join(out, "raw_dump.c"), "w").write(src)

lines = ["#ifdef FILL_ARRAY"]
for f in files:
    p = os.path.join(sel, "verifier", f)
    if not os.path.exists(p):
        sys.exit("missing " + p)
    lines.append('{ .descr = "@@FILE %s" },' % f)
    lines.append('#include "%s"' % os.path.abspath(p))
lines.append("#endif")
open(os.path.join(out, "verifier", "tests.h"), "w").write("\n".join(lines) + "\n")
