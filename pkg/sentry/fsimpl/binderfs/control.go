// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Ported from Linux drivers/android/binder/rust_binderfs.c: binderfs_binder_ctl_create, binder_ctl_ioctl
// (mainline a79543c1).

package binderfs

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

// controlInode is binder-control: its only job is BINDER_CTL_ADD.
type controlInode struct {
	implStatFS
	kernfs.InodeAlwaysValid
	kernfs.InodeAttrs
	kernfs.InodeNoopRefCount
	kernfs.InodeNotAnonymous
	kernfs.InodeNotDirectory
	kernfs.InodeNotSymlink
	kernfs.InodeWatches
	kernfs.InodeFSOwned

	fs    *filesystem
	minor uint32
}

var _ kernfs.Inode = (*controlInode)(nil)

// Keep implements kernfs.Inode.Keep.
func (*controlInode) Keep() bool {
	return true
}

// Stat implements kernfs.Inode.Stat.
func (c *controlInode) Stat(ctx context.Context, fs *vfs.Filesystem, opts vfs.StatOptions) (linux.Statx, error) {
	stat, err := c.InodeAttrs.Stat(ctx, fs, opts)
	if err != nil {
		return linux.Statx{}, err
	}
	stat.RdevMajor = c.fs.major
	stat.RdevMinor = c.minor
	return stat, nil
}

// Open implements kernfs.Inode.Open.
func (c *controlInode) Open(ctx context.Context, rp *vfs.ResolvingPath, d *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd := &controlFD{fs: c.fs}
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), rp.Mount(), d.VFSDentry(), &vfs.FileDescriptionOptions{
		DenyPRead:         true,
		DenyPWrite:        true,
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

// controlFD implements vfs.FileDescriptionImpl for an open binder-control.
type controlFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	fs *filesystem
}

// Release implements vfs.FileDescriptionImpl.Release.
func (*controlFD) Release(context.Context) {}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl (binder_ctl_ioctl).
func (fd *controlFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	if args[1].Uint() != linux.BINDER_CTL_ADD {
		return 0, linuxerr.EINVAL
	}
	addr := hostarch.Addr(args[2].Pointer())
	buf := make([]byte, linux.SizeOfBinderfsDevice)
	if _, err := uio.CopyIn(ctx, addr, buf, usermem.IOOpts{}); err != nil {
		return 0, linuxerr.EFAULT
	}
	var req linux.BinderfsDevice
	req.UnmarshalBytes(buf)
	req.Name[linux.BINDERFS_MAX_NAME] = 0
	name := req.Name[:]
	for i, c := range name {
		if c == 0 {
			name = name[:i]
			break
		}
	}
	err := fd.fs.createDevice(ctx, string(name), func(major, minor uint32) error {
		req.Major, req.Minor = major, minor
		req.MarshalBytes(buf)
		if _, err := uio.CopyOut(ctx, addr, buf, usermem.IOOpts{}); err != nil {
			return linuxerr.EFAULT
		}
		return nil
	})
	return 0, err
}
