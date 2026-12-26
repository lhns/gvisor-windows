// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

package proc

import (
	"bytes"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// kmsgFile is /proc/kmsg (fs/proc/kmsg.c): mode 0400, opening and reading
// need CAP_SYSLOG, and reads block until there is a record and consume it
// from the kernel log, which /dev/kmsg shares.
//
// +stateify savable
type kmsgFile struct {
	kernfs.DynamicBytesFile

	k *kernel.Kernel
}

var _ dynamicInode = (*kmsgFile)(nil)

// Generate implements vfs.DynamicBytesSource.Generate. It is not used: Open
// returns a kmsgFD.
func (f *kmsgFile) Generate(ctx context.Context, buf *bytes.Buffer) error { return nil }

// Open implements kernfs.Inode.Open.
func (f *kmsgFile) Open(ctx context.Context, rp *vfs.ResolvingPath, d *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	if !rp.Credentials().HasRootCapability(linux.CAP_SYSLOG) {
		return nil, linuxerr.EPERM
	}
	fd := &kmsgFD{k: f.k, inode: f}
	fd.LockFD.Init(f.Locks())
	if err := fd.vfsfd.Init(fd, opts.Flags, rp.Credentials(), rp.Mount(), d.VFSDentry(), &vfs.FileDescriptionOptions{DenySpliceIn: true}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

// kmsgFD is an open /proc/kmsg.
//
// +stateify savable
type kmsgFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.LockFD

	k     *kernel.Kernel
	inode kernfs.Inode
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *kmsgFD) Release(context.Context) {}

// Read implements vfs.FileDescriptionImpl.Read: syslog(SYSLOG_ACTION_READ).
func (fd *kmsgFD) Read(ctx context.Context, dst usermem.IOSequence, _ vfs.ReadOptions) (int64, error) {
	if dst.NumBytes() == 0 {
		return 0, nil
	}
	b := fd.k.Syslog().Consume(int(dst.NumBytes()))
	if len(b) == 0 {
		return 0, linuxerr.ErrWouldBlock
	}
	n, err := dst.CopyOut(ctx, b)
	return int64(n), err
}

// Stat implements vfs.FileDescriptionImpl.Stat.
func (fd *kmsgFD) Stat(ctx context.Context, opts vfs.StatOptions) (linux.Statx, error) {
	return fd.inode.Stat(ctx, fd.vfsfd.VirtualDentry().Mount().Filesystem(), opts)
}

// SetStat implements vfs.FileDescriptionImpl.SetStat.
func (fd *kmsgFD) SetStat(context.Context, vfs.SetStatOptions) error { return linuxerr.EPERM }

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (fd *kmsgFD) Epollable() bool { return true }

// Readiness implements waiter.Waitable.Readiness.
func (fd *kmsgFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	if mask&waiter.ReadableEvents != 0 && fd.k.Syslog().HasUnconsumed() {
		return waiter.ReadableEvents
	}
	return 0
}

// EventRegister implements waiter.Waitable.EventRegister.
func (fd *kmsgFD) EventRegister(e *waiter.Entry) error {
	return fd.k.Syslog().EventRegister(e)
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (fd *kmsgFD) EventUnregister(e *waiter.Entry) {
	fd.k.Syslog().EventUnregister(e)
}
