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

package binder

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

// NewFD opens the device: one Process per open file.
//
// Ported from the file operations of Linux
// drivers/android/binder/rust_binder_main.rs (mainline a79543c1).
func (c *Context) NewFD(ctx context.Context, mnt *vfs.Mount, d *vfs.Dentry, flags uint32) (*vfs.FileDescription, error) {
	var tg *kernel.ThreadGroup
	if t := kernel.TaskFromContext(ctx); t != nil {
		tg = t.ThreadGroup()
	}
	fd := &FD{proc: newProcess(c, tg)}
	if err := fd.vfsfd.Init(fd, flags, auth.CredentialsFromContext(ctx), mnt, d, &vfs.FileDescriptionOptions{
		DenyPRead:         true,
		DenyPWrite:        true,
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

// FD implements vfs.FileDescriptionImpl for an open binder device.
type FD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	proc *Process
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *FD) Release(context.Context) {
	fd.proc.release()
}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl. M1 knows only
// BINDER_VERSION; the rest is M2.
func (fd *FD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	switch cmd := args[1].Uint(); cmd {
	case linux.BINDER_VERSION:
		// The driver only stores the protocol version; it does not read the struct.
		// A bad pointer is EINVAL in the C driver (the native control), not EFAULT.
		ver := linux.BinderVersion{ProtocolVersion: linux.BINDER_CURRENT_PROTOCOL_VERSION}
		buf := make([]byte, ver.SizeBytes())
		ver.MarshalBytes(buf)
		if _, err := uio.CopyOut(ctx, hostarch.Addr(args[2].Pointer()), buf, usermem.IOOpts{}); err != nil {
			return 0, linuxerr.EINVAL
		}
		return 0, nil
	default:
		return 0, linuxerr.EINVAL
	}
}
