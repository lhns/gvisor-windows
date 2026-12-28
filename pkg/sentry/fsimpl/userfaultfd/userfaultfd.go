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

// Package userfaultfd implements the userfaultfd file and /dev/userfaultfd
// (ADR 0081), following Linux 6.6 fs/userfaultfd.c: SIGBUS mode only. The
// memory-management half is mm.Uffd.
package userfaultfd

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// supportedFeatures is what UFFDIO_API reports and accepts. Everything else
// (events, WP, MINOR, shmem) is not implemented.
const supportedFeatures = linux.UFFD_FEATURE_SIGBUS

// apiIoctls is the ioctl mask of UFFDIO_API's output.
const apiIoctls = 1<<linux.UFFDIO_NR_API | 1<<linux.UFFDIO_NR_REGISTER | 1<<linux.UFFDIO_NR_UNREGISTER

// FileDescription implements vfs.FileDescriptionImpl for a userfaultfd.
type FileDescription struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	u     *mm.Uffd
	queue waiter.Queue
}

var _ vfs.FileDescriptionImpl = (*FileDescription)(nil)

// New creates a userfaultfd for the address space m of the calling task
// (Linux new_userfaultfd). flags are O_CLOEXEC|O_NONBLOCK|UFFD_USER_MODE_ONLY;
// the caller has checked them.
func New(ctx context.Context, vfsObj *vfs.VirtualFilesystem, m *mm.MemoryManager, flags uint32) (*vfs.FileDescription, error) {
	vd := vfsObj.NewAnonVirtualDentry("[userfaultfd]")
	defer vd.DecRef(ctx)
	fd := &FileDescription{u: mm.NewUffd(m)}
	statusFlags := uint32(linux.O_RDONLY) | flags&linux.O_NONBLOCK
	if err := fd.vfsfd.Init(fd, statusFlags, auth.CredentialsFromContext(ctx), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		DenyPRead:         true,
		DenyPWrite:        true,
		DenySpliceIn:      true,
	}); err != nil {
		fd.u.Release(ctx)
		return nil, err
	}
	return &fd.vfsfd, nil
}

// Release implements vfs.FileDescriptionImpl.Release (userfaultfd_release).
func (fd *FileDescription) Release(ctx context.Context) {
	fd.u.Release(ctx)
}

// Read implements vfs.FileDescriptionImpl.Read. In SIGBUS mode no event is
// ever queued, so a read waits (or fails with EAGAIN) after the checks of
// userfaultfd_read.
func (fd *FileDescription) Read(ctx context.Context, dst usermem.IOSequence, _ vfs.ReadOptions) (int64, error) {
	if !fd.u.Initialized() {
		return 0, linuxerr.EINVAL
	}
	if dst.NumBytes() < linux.SizeOfUffdMsg {
		return 0, linuxerr.EINVAL
	}
	return 0, linuxerr.ErrWouldBlock
}

// Readiness implements waiter.Waitable.Readiness (userfaultfd_poll): an
// error before the handshake and on a blocking descriptor, never readable.
func (fd *FileDescription) Readiness(mask waiter.EventMask) waiter.EventMask {
	if !fd.u.Initialized() || fd.vfsfd.StatusFlags()&linux.O_NONBLOCK == 0 {
		return mask & waiter.EventErr
	}
	return 0
}

// EventRegister implements waiter.Waitable.EventRegister.
func (fd *FileDescription) EventRegister(e *waiter.Entry) error {
	fd.queue.EventRegister(e)
	return nil
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (fd *FileDescription) EventUnregister(e *waiter.Entry) {
	fd.queue.EventUnregister(e)
}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (fd *FileDescription) Epollable() bool {
	return true
}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl (userfaultfd_ioctl).
func (fd *FileDescription) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	cmd := args[1].Uint()
	addr := args[2].Pointer()
	if cmd != linux.UFFDIO_API && !fd.u.Initialized() {
		return 0, linuxerr.EINVAL
	}
	var err error
	switch cmd {
	case linux.UFFDIO_API:
		err = fd.api(ctx, uio, addr)
	case linux.UFFDIO_REGISTER:
		err = fd.register(ctx, uio, addr)
	case linux.UFFDIO_UNREGISTER:
		err = fd.unregister(ctx, uio, addr)
	case linux.UFFDIO_WAKE:
		err = fd.wake(ctx, uio, addr)
	case linux.UFFDIO_COPY:
		err = fd.copy(ctx, uio, addr, false)
	case linux.UFFDIO_ZEROPAGE:
		err = fd.copy(ctx, uio, addr, true)
	default:
		err = linuxerr.EINVAL
	}
	return 0, err
}

// words reads n u64 fields at addr.
func words(ctx context.Context, uio usermem.IO, addr hostarch.Addr, n int) ([]uint64, error) {
	buf := make([]byte, 8*n)
	if _, err := uio.CopyIn(ctx, addr, buf, usermem.IOOpts{}); err != nil {
		return nil, linuxerr.EFAULT
	}
	w := make([]uint64, n)
	for i := range w {
		w[i] = hostarch.ByteOrder.Uint64(buf[8*i:])
	}
	return w, nil
}

// putWord writes the u64 field at index i of the struct at addr.
func putWord(ctx context.Context, uio usermem.IO, addr hostarch.Addr, i int, v uint64) error {
	var buf [8]byte
	hostarch.ByteOrder.PutUint64(buf[:], v)
	if _, err := uio.CopyOut(ctx, addr+hostarch.Addr(8*i), buf[:], usermem.IOOpts{}); err != nil {
		return linuxerr.EFAULT
	}
	return nil
}

// api is userfaultfd_api: report what exists, then enable the features.
func (fd *FileDescription) api(ctx context.Context, uio usermem.IO, addr hostarch.Addr) error {
	w, err := words(ctx, uio, addr, 3)
	if err != nil {
		return err
	}
	reject := func(err error) error {
		// err_out: the output is zeroed.
		for i := 0; i < 3; i++ {
			if perr := putWord(ctx, uio, addr, i, 0); perr != nil {
				return perr
			}
		}
		return err
	}
	if w[0] != linux.UFFD_API || w[1]&^supportedFeatures != 0 {
		return reject(linuxerr.EINVAL)
	}
	if err := putWord(ctx, uio, addr, 1, supportedFeatures); err != nil {
		return err
	}
	if err := putWord(ctx, uio, addr, 2, apiIoctls); err != nil {
		return err
	}
	if err := fd.u.Init(w[1]); err != nil {
		return reject(err)
	}
	return nil
}

// register is userfaultfd_register. Only MODE_MISSING exists here; WP and
// MINOR are refused as an unsupported feature is.
func (fd *FileDescription) register(ctx context.Context, uio usermem.IO, addr hostarch.Addr) error {
	w, err := words(ctx, uio, addr, 3)
	if err != nil {
		return err
	}
	start, length, mode := w[0], w[1], w[2]
	if mode == 0 || mode&^(linux.UFFDIO_REGISTER_MODE_MISSING|linux.UFFDIO_REGISTER_MODE_WP|linux.UFFDIO_REGISTER_MODE_MINOR) != 0 {
		return linuxerr.EINVAL
	}
	if mode != linux.UFFDIO_REGISTER_MODE_MISSING {
		return linuxerr.EINVAL
	}
	if err := fd.u.ValidateRange(start, length, true); err != nil {
		return err
	}
	ioctls, err := fd.u.Register(ctx, start, length)
	if err != nil {
		return err
	}
	return putWord(ctx, uio, addr, 3, ioctls)
}

func (fd *FileDescription) unregister(ctx context.Context, uio usermem.IO, addr hostarch.Addr) error {
	w, err := words(ctx, uio, addr, 2)
	if err != nil {
		return err
	}
	if err := fd.u.ValidateRange(w[0], w[1], true); err != nil {
		return err
	}
	return fd.u.Unregister(ctx, w[0], w[1])
}

// wake only validates: nothing ever waits in SIGBUS mode.
func (fd *FileDescription) wake(ctx context.Context, uio usermem.IO, addr hostarch.Addr) error {
	w, err := words(ctx, uio, addr, 2)
	if err != nil {
		return err
	}
	return fd.u.ValidateRange(w[0], w[1], true)
}

// copy is userfaultfd_copy (zero == false) and userfaultfd_zeropage (zero ==
// true). The result field (.copy, .zeropage) is the byte count, or -errno if
// nothing was done; a partial result is reported as EAGAIN.
func (fd *FileDescription) copy(ctx context.Context, uio usermem.IO, addr hostarch.Addr, zero bool) error {
	var dst, length, src, mode uint64
	var resultIdx int
	if zero {
		w, err := words(ctx, uio, addr, 3)
		if err != nil {
			return err
		}
		dst, length, mode, resultIdx = w[0], w[1], w[2], 3
	} else {
		w, err := words(ctx, uio, addr, 4)
		if err != nil {
			return err
		}
		dst, src, length, mode, resultIdx = w[0], w[1], w[2], w[3], 4
		if err := fd.u.ValidateRange(src, length, false); err != nil {
			return err
		}
	}
	if err := fd.u.ValidateRange(dst, length, true); err != nil {
		return err
	}
	if zero && mode&^linux.UFFDIO_ZEROPAGE_MODE_DONTWAKE != 0 {
		return linuxerr.EINVAL
	}
	if !zero && mode&^(linux.UFFDIO_COPY_MODE_DONTWAKE|linux.UFFDIO_COPY_MODE_WP) != 0 {
		return linuxerr.EINVAL
	}
	if !zero && mode&linux.UFFDIO_COPY_MODE_WP != 0 {
		// WP is not registrable here, so Linux fails with EINVAL as well
		// (mfill_atomic: the vma is not VM_UFFD_WP).
		return linuxerr.EINVAL
	}

	var read func(buf []byte, off uint64) error
	if !zero {
		read = func(buf []byte, off uint64) error {
			_, err := uio.CopyIn(ctx, hostarch.Addr(src+off), buf, usermem.IOOpts{})
			return err
		}
	}
	n, err := fd.u.Copy(ctx, hostarch.Addr(dst), length, read)
	if n == 0 && err == linuxerr.ESRCH {
		return err
	}
	result := int64(n)
	if n == 0 {
		// Every error from Copy is a linuxerr.
		result = -int64(linuxerr.ToUnix(err.(*errors.Error)))
	}
	if perr := putWord(ctx, uio, addr, resultIdx, uint64(result)); perr != nil {
		return perr
	}
	if n == 0 {
		return err
	}
	if n != length {
		return linuxerr.EAGAIN
	}
	return nil
}
