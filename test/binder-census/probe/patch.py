#!/usr/bin/env python3
"""CI-only probe stubs for the binder census: the smallest change past each
fatal gap redroid's init hits under tree runsc, so the next one shows. Never
merged; each stub is a placeholder for a real node. Applied in order; each
edit must match exactly once (an upstream change fails the probe loudly).

usage: patch.py TREE [STUB ...]   (default: all)
"""
import sys

STUBS = {
    # Death 1 (runs 51875985173, 51879571043): fsetxattr(security.selinux) on
    # tmpfs is EOPNOTSUPP; bionic's property-area init is fatal on it.
    'secxattr': [('pkg/sentry/vfs/permissions.go',
                  '\t\tif name == linux.XATTR_SECURITY_CAPABILITY {\n\t\t\treturn nil\n\t\t}\n\t\treturn linuxerr.EOPNOTSUPP\n',
                  '\t\treturn nil // probe stub: every security.* xattr, as Linux tmpfs\n')],
    # memfd_create(MFD_NOEXEC_SEAL|MFD_EXEC) is EINVAL; NOEXEC_SEAL implies sealing.
    'memfd': [('pkg/sentry/syscalls/linux/sys_file.go',
               'memfdAllFlags   = uint32(linux.MFD_CLOEXEC | linux.MFD_ALLOW_SEALING)',
               'memfdAllFlags   = uint32(linux.MFD_CLOEXEC | linux.MFD_ALLOW_SEALING | 0x8 | 0x10) // probe stub: MFD_NOEXEC_SEAL, MFD_EXEC'),
              ('pkg/sentry/syscalls/linux/sys_file.go',
               'allowSeals := flags&linux.MFD_ALLOW_SEALING != 0',
               'allowSeals := flags&(linux.MFD_ALLOW_SEALING|0x8) != 0')],
    # /dev/kmsg (1:11) has no device: ENXIO. Probe: a null device, so init's
    # log still shows in the strace log as writes.
    'kmsg': [('pkg/sentry/devices/memdev/memdev.go',
              '\t\turandomDevMinor: {randomDevice{}, "urandom"},\n',
              '\t\turandomDevMinor: {randomDevice{}, "urandom"},\n\t\t11:              {nullDevice{}, "kmsg"}, // probe stub\n')],
}

def main():
    tree, names = sys.argv[1], sys.argv[2:] or list(STUBS)
    for n in names:
        for path, old, new in STUBS[n]:
            p = f'{tree}/{path}'
            s = open(p).read()
            if s.count(old) != 1:
                sys.exit(f'{n}: {path}: expected 1 match, found {s.count(old)}')
            open(p, 'w').write(s.replace(old, new))
        print('applied', n)

main()
