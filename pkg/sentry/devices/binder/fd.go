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
	"gvisor.dev/gvisor/pkg/waiter"
)

// NewFD opens the device: one Process per open file.
//
// Ported from the file operations of Linux
// drivers/android/binder/rust_binder_main.rs and Process::open/ioctl/poll in
// process.rs (mainline a79543c1).
func (c *Context) NewFD(ctx context.Context, mnt *vfs.Mount, d *vfs.Dentry, flags uint32) (*vfs.FileDescription, error) {
	var tg *kernel.ThreadGroup
	var k *kernel.Kernel
	if t := kernel.TaskFromContext(ctx); t != nil {
		tg = t.ThreadGroup()
		k = t.Kernel()
	}
	fd := &FD{proc: newProcess(c, k, tg)}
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

// OnClose implements vfs.FileDescriptionImpl.OnClose (Rust: flush).
func (fd *FD) OnClose(context.Context) error {
	fd.proc.flush()
	return nil
}

// EventRegister implements waiter.Waitable.EventRegister.
func (fd *FD) EventRegister(e *waiter.Entry) error {
	fd.proc.poll.EventRegister(e)
	return nil
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (fd *FD) EventUnregister(e *waiter.Entry) {
	fd.proc.poll.EventUnregister(e)
}

// Epollable implements vfs.FileDescriptionImpl.Epollable: binder_poll is a
// file operation, and libbinder's Looper users (servicemanager) epoll the fd.
func (fd *FD) Epollable() bool { return true }

// Readiness implements waiter.Waitable.Readiness.
func (fd *FD) Readiness(mask waiter.EventMask) waiter.EventMask {
	return fd.proc.readiness() & mask
}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl.
//
// Ported from Process::ioctl, ioctl_write_only and ioctl_write_read (Rust):
// the direction in the command picks the table; an unknown command is EINVAL.
// BINDER_FREEZE and BINDER_GET_FROZEN_INFO are not implemented (ADR 0077) and
// are EINVAL too.
func (fd *FD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	t := kernel.TaskFromContext(ctx)
	if t == nil {
		return 0, linuxerr.EINVAL
	}
	cmd := args[1].Uint()
	arg := hostarch.Addr(args[2].Pointer())
	p := fd.proc
	switch (cmd >> linux.IOC_DIRSHIFT) & 3 {
	case linux.IOC_WRITE:
		return 0, p.ioctlWriteOnly(t, cmd, arg)
	case linux.IOC_READ | linux.IOC_WRITE:
		return 0, p.ioctlWriteRead(t, cmd, arg, fd.vfsfd.StatusFlags()&linux.O_NONBLOCK == 0)
	}
	return 0, linuxerr.EINVAL
}

func copyInU32(t *kernel.Task, addr hostarch.Addr) (uint32, error) {
	var b [4]byte
	if _, err := t.CopyInBytes(addr, b[:]); err != nil {
		// binder_ioctl reports a bad pointer as EINVAL here.
		return 0, linuxerr.EINVAL
	}
	return hostarch.ByteOrder.Uint32(b[:]), nil
}

func (p *Process) ioctlWriteOnly(t *kernel.Task, cmd uint32, arg hostarch.Addr) error {
	if cmd == linux.BINDER_FREEZE {
		return linuxerr.EINVAL
	}
	th, err := p.getCurrentThread(t)
	if err != nil {
		return err
	}
	switch cmd {
	case linux.BINDER_SET_MAX_THREADS:
		max, err := copyInU32(t, arg)
		if err != nil {
			return err
		}
		p.mu.Lock()
		p.maxThreads = max
		p.mu.Unlock()
	case linux.BINDER_THREAD_EXIT:
		p.removeThread(th)
	case linux.BINDER_SET_CONTEXT_MGR:
		return p.setAsManager(t, nil, th)
	case linux.BINDER_SET_CONTEXT_MGR_EXT:
		buf := make([]byte, linux.SizeOfFlatBinderObject)
		if _, err := t.CopyInBytes(arg, buf); err != nil {
			return linuxerr.EINVAL
		}
		var obj linux.FlatBinderObject
		obj.UnmarshalBytes(buf)
		return p.setAsManager(t, &obj, th)
	case linux.BINDER_ENABLE_ONEWAY_SPAM_DETECTION:
		enabled, err := copyInU32(t, arg)
		if err != nil {
			return err
		}
		p.mu.Lock()
		p.onewaySpamDetectionEnabled = enabled != 0
		p.mu.Unlock()
	default:
		return linuxerr.EINVAL
	}
	return nil
}

func (p *Process) ioctlWriteRead(t *kernel.Task, cmd uint32, arg hostarch.Addr, blocking bool) error {
	switch cmd {
	case linux.BINDER_WRITE_READ:
		th, err := p.getCurrentThread(t)
		if err != nil {
			return err
		}
		return th.writeRead(t, arg, blocking)
	case linux.BINDER_GET_NODE_DEBUG_INFO:
		buf := make([]byte, linux.SizeOfBinderNodeDebugInfo)
		if _, err := t.CopyInBytes(arg, buf); err != nil {
			return err
		}
		var in linux.BinderNodeDebugInfo
		in.UnmarshalBytes(buf)
		out := p.getNodeDebugInfo(in)
		out.MarshalBytes(buf)
		_, err := t.CopyOutBytes(arg, buf)
		return err
	case linux.BINDER_GET_NODE_INFO_FOR_REF:
		buf := make([]byte, linux.SizeOfBinderNodeInfoForRef)
		if _, err := t.CopyInBytes(arg, buf); err != nil {
			return err
		}
		var out linux.BinderNodeInfoForRef
		out.UnmarshalBytes(buf)
		if err := p.getNodeInfoFromRef(&out); err != nil {
			return err
		}
		out.MarshalBytes(buf)
		_, err := t.CopyOutBytes(arg, buf)
		return err
	case linux.BINDER_VERSION:
		// The driver only stores the protocol version; it does not read the
		// struct. A bad pointer is EINVAL in the C driver (the native control),
		// not EFAULT.
		ver := linux.BinderVersion{ProtocolVersion: linux.BINDER_CURRENT_PROTOCOL_VERSION}
		buf := make([]byte, ver.SizeBytes())
		ver.MarshalBytes(buf)
		if _, err := t.CopyOutBytes(arg, buf); err != nil {
			return linuxerr.EINVAL
		}
		return nil
	case linux.BINDER_GET_EXTENDED_ERROR:
		th, err := p.getCurrentThread(t)
		if err != nil {
			return err
		}
		ee := th.getExtendedError()
		buf := make([]byte, linux.SizeOfBinderExtendedError)
		ee.MarshalBytes(buf)
		_, err = t.CopyOutBytes(arg, buf)
		return err
	}
	return linuxerr.EINVAL
}
