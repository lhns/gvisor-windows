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

PROBE_REBOOT = """package linux

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
)

// ProbeReboot is a probe stub: reboot(2) logs the caller and reason, then ends
// the sandbox, so a fatal path in the guest's init never stalls a run.
func ProbeReboot(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	if !t.HasRootCapability(linux.CAP_SYS_BOOT) {
		return 0, nil, linuxerr.EPERM
	}
	reason := ""
	if args[2].Uint() == 0xa1b2c3d4 { // LINUX_REBOOT_CMD_RESTART2
		reason, _ = t.CopyInString(args[3].Pointer(), 256)
	}
	log.Warningf("PROBE reboot by %q (tid %d): cmd %#x reason %q", t.Name(), t.ThreadID(), args[2].Uint(), reason)
	t.Kernel().Kill(linux.WaitStatusExit(0))
	return 0, nil, nil
}
"""

PROBE_PSI = """package proc

import (
	"bytes"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

// probePressureFile is a probe stub for /proc/pressure/*: zero pressure,
// trigger writes accepted, triggers never fire.
type probePressureFile struct {
	kernfs.DynamicBytesFile
}

func (*probePressureFile) Generate(ctx context.Context, buf *bytes.Buffer) error {
	buf.WriteString("some avg10=0.00 avg60=0.00 avg300=0.00 total=0\\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\\n")
	return nil
}

func (*probePressureFile) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	return src.NumBytes(), nil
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
    # Every death so far ends in init's fatal reboot, which is ENOSYS and spins.
    # Probe: reboot(2) logs who asked and why, then ends the sandbox.
    'reboot': [('pkg/sentry/syscalls/linux/linux64.go',
                '\t\t169: syscalls.CapError("reboot", linux.CAP_SYS_BOOT, "", nil),\n',
                '\t\t169: syscalls.Supported("reboot", ProbeReboot), // probe stub\n'),
               ('pkg/sentry/syscalls/linux/sys_probe_reboot.go', None, PROBE_REBOOT)],
    # Death 4 (run 51891418522): every service fails createProcessGroup
    # (mkdir /sys/fs/cgroup EPERM, mkdir /sys/fs/cgroup/uid_0 EPERM). First-stage
    # init mounts sysfs on /sys; natively that is EBUSY (one sysfs per netns,
    # already mounted there) and docker's /sys/fs/cgroup mount stays visible.
    # Under runsc the new sysfs covers it. Probe: EBUSY as Linux.
    'sysfs-busy': [('pkg/sentry/vfs/mount.go',
                    'func (vfs *VirtualFilesystem) MountAt(ctx context.Context, creds *auth.Credentials, source string, target *PathOperation, fsTypeName string, opts *MountOptions) (*Mount, error) {\n',
                    'func (vfs *VirtualFilesystem) MountAt(ctx context.Context, creds *auth.Credentials, source string, target *PathOperation, fsTypeName string, opts *MountOptions) (*Mount, error) {\n'
                    '\tif fsTypeName == "sysfs" { // probe stub: sysfs again on a sysfs mount root is EBUSY, as on Linux\n'
                    '\t\tif vd, err := vfs.GetDentryAt(ctx, creds, target, &GetDentryOptions{}); err == nil {\n'
                    '\t\t\tbusy := vd.mount.root == vd.dentry && vd.mount.fs.FilesystemType().Name() == "sysfs"\n'
                    '\t\t\tvd.DecRef(ctx)\n'
                    '\t\t\tif busy {\n\t\t\t\treturn nil, linuxerr.EBUSY\n\t\t\t}\n\t\t}\n\t}\n')],
    # Round 7 (51930856173, flat): with APEXes active, init's service setup
    # aborts every capability-holding service (logd, lmkd, surfaceflinger,
    # HALs): prctl(PR_SET_SECUREBITS) with the *_LOCKED bits is EPERM.
    # Probe: accept the lock bits (locks not enforced).
    'securebits': [('pkg/sentry/kernel/task_identity.go',
                    '\tsupported := uint64(linux.SECBIT_KEEP_CAPS | linux.SECBIT_NO_SETUID_FIXUP)\n',
                    '\tsupported := uint64(linux.SECBIT_KEEP_CAPS | linux.SECBIT_NO_SETUID_FIXUP | 0x2 | 0x8 | 0x20 | 0x80) // probe stub: *_LOCKED accepted, not enforced\n')],
    # ueventd aborts: "Could not open uevent socket" (bind with all groups is
    # EOPNOTSUPP; netd's rtnetlink groups too). Probe: unsupported groups dropped.
    'nlgroups': [('pkg/sentry/socket/netlink/socket.go',
                  'func (s *Socket) joinGroups(groups uint64) *syserr.Error {\n\tif groups&supportedGroups != groups {\n\t\treturn syserr.ErrNotSupported\n\t}\n',
                  'func (s *Socket) joinGroups(groups uint64) *syserr.Error {\n\tif s.Protocol() != linux.NETLINK_ROUTE {\n\t\treturn nil // probe stub: uevent etc. groups accepted, nothing delivered\n\t}\n\tgroups &= supportedGroups // probe stub: unsupported groups dropped\n')],
    # prng_seeder hangs forever: no /dev/hw_random (misc 10:183). Probe: random bytes.
    'hwrng': [('pkg/sentry/devices/memdev/memdev.go',
               '\t\turandomDevMinor: {randomDevice{}, "urandom"},\n',
               '\t\turandomDevMinor: {randomDevice{}, "urandom"},\n\t\t183:             {randomDevice{}, "hw_random"}, // probe stub (Linux: misc 10:183)\n')],
    # Round 8 (51932976525): lmkd exits: no PSI (/proc/pressure/memory) and no
    # memcg memory.pressure_level ("Kernel does not support memory pressure
    # events"); lmkd is critical in a real boot. Probe: PSI files that accept
    # trigger writes and never fire.
    'psi': [('pkg/sentry/fsimpl/proc/tasks.go',
             '\t\t"loadavg":        fs.newInode(ctx, root, 0444, &loadavgData{}),\n',
             '\t\t"loadavg":        fs.newInode(ctx, root, 0444, &loadavgData{}),\n'
             '\t\t"pressure": fs.newStaticDir(ctx, root, map[string]kernfs.Inode{ // probe stub\n'
             '\t\t\t"memory": fs.newInode(ctx, root, 0666, &probePressureFile{}),\n'
             '\t\t\t"cpu":    fs.newInode(ctx, root, 0666, &probePressureFile{}),\n'
             '\t\t\t"io":     fs.newInode(ctx, root, 0666, &probePressureFile{}),\n'
             '\t\t}),\n'),
            ('pkg/sentry/fsimpl/proc/probe_psi.go', None, PROBE_PSI)],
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
