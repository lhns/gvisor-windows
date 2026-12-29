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

package userfaultfd

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

// DevMinor is the minor of /dev/userfaultfd (a misc device, major 10) in the
// Sentry. Linux assigns it dynamically; runsc switches a spec node to this
// number (runsc/boot/vfs.go).
const DevMinor = 124

// Register registers /dev/userfaultfd. It has no Pathname: the node exists
// only if the container's spec has it, as with runc.
func Register(vfsObj *vfs.VirtualFilesystem) error {
	return vfsObj.RegisterDevice(vfs.CharDevice, linux.MISC_MAJOR, DevMinor, device{}, &vfs.RegisterDeviceOptions{
		GroupName: "misc",
	})
}

// NewForTask is the common part of userfaultfd(2) and USERFAULTFD_IOC_NEW
// (new_userfaultfd): an fd in t's table for a context on t's address space.
func NewForTask(t *kernel.Task, flags int32) (int32, error) {
	const allowed = linux.O_CLOEXEC | linux.O_NONBLOCK | linux.UFFD_USER_MODE_ONLY
	if flags&^allowed != 0 {
		return 0, linuxerr.EINVAL
	}
	file, err := New(t, t.Kernel().VFS(), t.MemoryManager(), uint32(flags))
	if err != nil {
		return 0, err
	}
	defer file.DecRef(t)
	return t.NewFDFrom(0, file, kernel.FDFlags{CloseOnExec: flags&linux.O_CLOEXEC != 0})
}

// device implements vfs.Device for /dev/userfaultfd.
//
// +stateify savable
type device struct{}

// Open implements vfs.Device.Open.
func (device) Open(ctx context.Context, mnt *vfs.Mount, vfsd *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd := &deviceFD{}
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), mnt, vfsd, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		DenyPRead:         true,
		DenyPWrite:        true,
	}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

// deviceFD implements vfs.FileDescriptionImpl for an open /dev/userfaultfd.
type deviceFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
}

// Release implements vfs.FileDescriptionImpl.Release.
func (*deviceFD) Release(context.Context) {}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl (userfaultfd_dev_ioctl). The
// device's permission is the node's mode; the vm.unprivileged_userfaultfd
// sysctl is not consulted.
func (*deviceFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	if args[1].Uint() != linux.USERFAULTFD_IOC_NEW {
		return 0, linuxerr.EINVAL
	}
	t := kernel.TaskFromContext(ctx)
	if t == nil {
		return 0, linuxerr.EINVAL
	}
	fd, err := NewForTask(t, args[2].Int())
	return uintptr(fd), err
}
