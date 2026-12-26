#!/usr/bin/env python3
"""CI-only probe stubs for the binder census: the smallest change past each
fatal gap redroid's init hits under tree runsc, so the next one shows. Never
merged; each stub is a placeholder for a real node. Applied in order; each
edit must match exactly once (an upstream change fails the probe loudly).

usage: patch.py TREE [STUB ...]   (default: all)
"""
import sys

PROBE_SYSCTL = """package proc

import (
	"bytes"
	"fmt"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
)

// probeIntFile is a probe stub: a sysctl that stores one integer in [min, max].
type probeIntFile struct {
	kernfs.DynamicBytesFile
	mu            sync.Mutex
	val, min, max int32
}

func (f *probeIntFile) Generate(ctx context.Context, buf *bytes.Buffer) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, err := fmt.Fprintf(buf, "%d\\n", f.val)
	return err
}

func (f *probeIntFile) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if offset != 0 {
		return 0, linuxerr.EINVAL
	}
	var b [1]int32
	n, err := ParseInt32Vec(ctx, src, b[:])
	if err != nil || n == 0 {
		return 0, err
	}
	if b[0] < f.min || b[0] > f.max {
		return 0, linuxerr.EINVAL
	}
	f.mu.Lock()
	f.val = b[0]
	f.mu.Unlock()
	return n, nil
}
"""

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
    # Death 2 (run 51883619574): /proc/sys/kernel/kptr_restrict is missing;
    # init's SetKptrRestrict is fatal. SetMmapRndBits (after coldboot) is fatal
    # the same way on /proc/sys/vm/mmap_rnd_bits; stubbed ahead.
    'sysctl': [('pkg/sentry/fsimpl/proc/tasks_sys.go',
                '\t\t\t"randomize_va_space": fs.newInode(ctx, root, 0644, newStaticFile("2\\n")),\n',
                '\t\t\t"randomize_va_space": fs.newInode(ctx, root, 0644, newStaticFile("2\\n")),\n\t\t\t"kptr_restrict":      fs.newInode(ctx, root, 0644, &probeIntFile{val: 0, min: 0, max: 2}), // probe stub\n'),
               ('pkg/sentry/fsimpl/proc/tasks_sys.go',
                '\t\t\t"max_map_count":     fs.newInode(ctx, root, 0444, newStaticFile("2147483647\\n")),\n',
                '\t\t\t"max_map_count":     fs.newInode(ctx, root, 0444, newStaticFile("2147483647\\n")),\n\t\t\t"mmap_rnd_bits":     fs.newInode(ctx, root, 0644, &probeIntFile{val: 28, min: 28, max: 32}), // probe stub\n\t\t\t"mmap_rnd_compat_bits": fs.newInode(ctx, root, 0644, &probeIntFile{val: 8, min: 8, max: 16}), // probe stub\n'),
               ('pkg/sentry/fsimpl/proc/probe_sysctl.go', None, PROBE_SYSCTL)],
}

def main():
    tree, names = sys.argv[1], sys.argv[2:] or list(STUBS)
    for n in names:
        for path, old, new in STUBS[n]:
            p = f'{tree}/{path}'
            if old is None:
                open(p, 'w').write(new)
                continue
            s = open(p).read()
            if s.count(old) != 1:
                sys.exit(f'{n}: {path}: expected 1 match, found {s.count(old)}')
            open(p, 'w').write(s.replace(old, new))
        print('applied', n)

main()
