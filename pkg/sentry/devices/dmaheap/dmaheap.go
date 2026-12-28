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

// Package dmaheap implements /dev/dma_heap/system and the dma-buf files it
// returns (ADR 0083), following Linux 6.6 drivers/dma-buf/dma-heap.c,
// drivers/dma-buf/heaps/system_heap.c and the user-visible parts of
// drivers/dma-buf/dma-buf.c. Android's media stack (Codec2, libdmabufheap)
// allocates its buffers here. A dma-buf is anonymous shared memory, backed
// like a memfd; the Sentry has no devices, so DMA_BUF_IOCTL_SYNC is a no-op.
//
// The device is registered only with --binder. Nothing here is checkpointable
// (--binder refuses checkpoint), so no type is marked savable.
package dmaheap

import (
	"bytes"
	"fmt"
	"sync"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

const (
	// heapName is the heap's name: its device node and exp_name.
	heapName = "system"

	// heapMinor is the minor of the "system" heap.
	heapMinor = 0

	// Linux's dma_heap_devnode gives no mode, so devtmpfs uses 0600.
	heapPerms = 0600

	// dmaBufNameLen is DMA_BUF_NAME_LEN.
	dmaBufNameLen = 32

	// DMA_HEAP_IOCTL_ALLOC is _IOWR('H', 0, struct dma_heap_allocation_data).
	dmaHeapIoctlAlloc = 0xc0184800
	// dmaHeapAllocSize is sizeof(struct dma_heap_allocation_data).
	dmaHeapAllocSize = 24
	// dmaHeapValidFDFlags is DMA_HEAP_VALID_FD_FLAGS.
	dmaHeapValidFDFlags = linux.O_CLOEXEC | linux.O_ACCMODE

	// DMA_BUF_IOCTL_SYNC is _IOW('b', 0, struct dma_buf_sync), and
	// DMA_BUF_SET_NAME_A and _B are _IOW('b', 1, u32 and u64).
	dmaBufIoctlSync     = 0x40086200
	dmaBufIoctlSetNameA = 0x40046201
	dmaBufIoctlSetNameB = 0x40086201

	dmaBufSyncRead  = 1 << 0
	dmaBufSyncWrite = 2 << 0
	dmaBufSyncRW    = dmaBufSyncRead | dmaBufSyncWrite
	dmaBufSyncEnd   = 1 << 2
	// dmaBufSyncValidFlagsMask is DMA_BUF_SYNC_VALID_FLAGS_MASK.
	dmaBufSyncValidFlagsMask = dmaBufSyncRW | dmaBufSyncEnd

	// The ioctl direction bits (asm-generic/ioctl.h): _IOC_WRITE is IOC_IN
	// and _IOC_READ is IOC_OUT.
	iocIn  = 1 << 30
	iocOut = 2 << 30
)

// Register registers /dev/dma_heap/system in vfsObj, on a dynamic char device
// major (vfs.DMAHeapDeviceMajorKey).
func Register(vfsObj *vfs.VirtualFilesystem) error {
	major, err := vfsObj.GetSharedDynamicCharDevMajor(vfs.DMAHeapDeviceMajorKey)
	if err != nil {
		return fmt.Errorf("allocating device major number for dma_heap: %w", err)
	}
	return vfsObj.RegisterDevice(vfs.CharDevice, major, heapMinor, heapDevice{}, &vfs.RegisterDeviceOptions{
		GroupName: "dma_heap",
		Pathname:  "dma_heap/" + heapName,
		FilePerms: heapPerms,
	})
}

// Minor is the minor number of /dev/dma_heap/system.
const Minor = heapMinor

// heapDevice implements vfs.Device for /dev/dma_heap/system.
type heapDevice struct{}

// Open implements vfs.Device.Open.
func (heapDevice) Open(ctx context.Context, mnt *vfs.Mount, vfsd *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd := &heapFD{}
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), mnt, vfsd, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

// heapFD implements vfs.FileDescriptionImpl for an open /dev/dma_heap/system.
// It has no read, write or llseek (dma_heap_open calls nonseekable_open).
type heapFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *heapFD) Release(context.Context) {}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl, as dma_heap_ioctl: only
// _IOC_NR picks the command, and the argument is copied in and out by the
// sizes the user's command number carries.
func (fd *heapFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	t := kernel.TaskFromContext(ctx)
	if t == nil {
		panic("Ioctl should be called from a task context")
	}
	ucmd := args[1].Uint()
	arg := args[2].Pointer()

	if ucmd&0xff >= 1 { // _IOC_NR; the command table has one entry
		return 0, linuxerr.EINVAL
	}
	const kcmd = dmaHeapIoctlAlloc
	outSize := int((ucmd >> 16) & 0x3fff) // _IOC_SIZE
	inSize := outSize
	if ucmd&kcmd&iocIn == 0 {
		inSize = 0
	}
	if ucmd&kcmd&iocOut == 0 {
		outSize = 0
	}
	ksize := max(inSize, outSize, dmaHeapAllocSize)
	kdata := make([]byte, ksize)
	if inSize > 0 {
		if _, err := t.CopyInBytes(arg, kdata[:inSize]); err != nil {
			return 0, err
		}
	}

	ret := fd.allocate(t, kdata)
	// As Linux, the argument is copied out even when the allocation failed.
	if outSize > 0 {
		if _, err := t.CopyOutBytes(arg, kdata[:outSize]); err != nil {
			return 0, linuxerr.EFAULT
		}
	}
	return 0, ret
}

// allocate is dma_heap_ioctl_allocate on the in-memory
// struct dma_heap_allocation_data, which it updates with the new fd.
func (fd *heapFD) allocate(t *kernel.Task, data []byte) error {
	length := hostarch.ByteOrder.Uint64(data[0:])
	fdField := hostarch.ByteOrder.Uint32(data[8:])
	fdFlags := hostarch.ByteOrder.Uint32(data[12:])
	heapFlags := hostarch.ByteOrder.Uint64(data[16:])

	if fdField != 0 {
		return linuxerr.EINVAL
	}
	if fdFlags&^dmaHeapValidFDFlags != 0 {
		return linuxerr.EINVAL
	}
	if heapFlags != 0 { // DMA_HEAP_VALID_HEAP_FLAGS is 0
		return linuxerr.EINVAL
	}

	// dma_heap_buffer_alloc: whole pages; a length that wraps is 0.
	rounded, ok := hostarch.Addr(length).RoundUp()
	if !ok || rounded == 0 {
		return linuxerr.EINVAL
	}
	// system_heap_allocate fails with ENOMEM when the pages run out. The
	// memory file is lazy, so refuse what the machine could never hold.
	mf := t.Kernel().MemoryFile()
	if uint64(rounded) > usage.TotalMemory(mf.TotalSize(), 0) {
		return linuxerr.ENOMEM
	}

	buf, err := newBuffer(t, uint64(rounded), fdFlags)
	if err != nil {
		return err
	}
	defer buf.DecRef(t)
	newFD, err := t.NewFDFrom(0, buf, kernel.FDFlags{CloseOnExec: fdFlags&linux.O_CLOEXEC != 0})
	if err != nil {
		return err
	}
	hostarch.ByteOrder.PutUint32(data[8:], uint32(newFD))
	return nil
}

// bufferFD implements vfs.FileDescriptionImpl for a dma-buf: an anonymous
// shared memory file of fixed size, as dma_buf_fops with the system heap's
// mmap. The memory is a memfd-style tmpfs file (backing); every operation
// that is not a dma-buf operation is refused.
type bufferFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.NoLockFD

	// backing holds the memory; this file has a reference.
	backing *vfs.FileDescription
	size    uint64

	nameMu sync.Mutex
	// name is the DMA_BUF_SET_NAME name, nil until set.
	name *string
}

// newBuffer returns a new dma-buf of size bytes (page-aligned), open with the
// access mode of fdFlags.
func newBuffer(t *kernel.Task, size uint64, fdFlags uint32) (*vfs.FileDescription, error) {
	// The name only shows in the path of the file ("/dmabuf:").
	backing, err := tmpfs.NewMemfd(t, t.Credentials(), t.Kernel().ShmMount(), false /* allowSeals */, false /* noExecSeal */, "dmabuf:")
	if err != nil {
		return nil, err
	}
	// The file is created at size 0 and grown to its fixed size here;
	// tmpfs allocates lazily, so this costs nothing until pages are touched.
	if err := backing.SetStat(t, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: size}}); err != nil {
		backing.DecRef(t)
		return nil, err
	}
	fd := &bufferFD{backing: backing, size: size}
	if err := fd.vfsfd.Init(fd, fdFlags&linux.O_ACCMODE, auth.CredentialsFromContext(t), backing.Mount(), backing.Dentry(), &vfs.FileDescriptionOptions{
		SpecialFile: true,
	}); err != nil {
		backing.DecRef(t)
		return nil, err
	}
	return &fd.vfsfd, nil
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *bufferFD) Release(ctx context.Context) {
	fd.backing.DecRef(ctx)
}

// Stat implements vfs.FileDescriptionImpl.Stat: the backing file's (a regular
// file, mode 0777, of the buffer's size, as Linux's anonymous inode).
func (fd *bufferFD) Stat(ctx context.Context, opts vfs.StatOptions) (linux.Statx, error) {
	return fd.backing.Stat(ctx, opts)
}

// SetStat implements vfs.FileDescriptionImpl.SetStat. The buffer never
// changes size; Linux's dma-buf inode only records a new i_size, which no
// dma-buf operation reads, so a size change is accepted and ignored.
func (fd *bufferFD) SetStat(ctx context.Context, opts vfs.SetStatOptions) error {
	opts.Stat.Mask &^= linux.STATX_SIZE
	if opts.Stat.Mask == 0 {
		return nil
	}
	return fd.backing.SetStat(ctx, opts)
}

// Seek implements vfs.FileDescriptionImpl.Seek, as dma_buf_llseek: only the
// size can be discovered.
func (fd *bufferFD) Seek(ctx context.Context, offset int64, whence int32) (int64, error) {
	var base int64
	switch whence {
	case linux.SEEK_END:
		base = int64(fd.size)
	case linux.SEEK_SET:
		base = 0
	default:
		return 0, linuxerr.EINVAL
	}
	if offset != 0 {
		return 0, linuxerr.EINVAL
	}
	return base, nil
}

// ConfigureMMap implements vfs.FileDescriptionImpl.ConfigureMMap, as
// dma_buf_mmap_internal and system_heap_mmap.
func (fd *bufferFD) ConfigureMMap(ctx context.Context, opts *memmap.MMapOpts) error {
	// vm_pgoff + vma_pages must not exceed the buffer.
	end := opts.Offset + opts.Length
	if end < opts.Offset || end > fd.size {
		return linuxerr.EINVAL
	}
	// system_heap_mmap calls remap_pfn_range one page at a time, which
	// refuses a private (copy-on-write) mapping of more than one page.
	if opts.Private && opts.Length > hostarch.PageSize {
		return linuxerr.EINVAL
	}
	return fd.backing.ConfigureMMap(ctx, opts)
}

// Epollable implements vfs.FileDescriptionImpl.Epollable. The buffer has no
// fences, so it is always ready (the default Readiness).
func (fd *bufferFD) Epollable() bool {
	return true
}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl, as dma_buf_ioctl.
func (fd *bufferFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	t := kernel.TaskFromContext(ctx)
	if t == nil {
		panic("Ioctl should be called from a task context")
	}
	arg := args[2].Pointer()
	switch args[1].Uint() {
	case dmaBufIoctlSync:
		var b [8]byte
		if _, err := t.CopyInBytes(arg, b[:]); err != nil {
			return 0, err
		}
		flags := hostarch.ByteOrder.Uint64(b[:])
		if flags&^dmaBufSyncValidFlagsMask != 0 {
			return 0, linuxerr.EINVAL
		}
		if flags&dmaBufSyncRW == 0 {
			return 0, linuxerr.EINVAL
		}
		// Begin and end of CPU access: nothing to flush.
		return 0, nil

	case dmaBufIoctlSetNameA, dmaBufIoctlSetNameB:
		// strndup_user(buf, DMA_BUF_NAME_LEN): at most 31 characters.
		name, err := t.CopyInString(arg, dmaBufNameLen)
		if err != nil {
			if linuxerr.Equals(linuxerr.ENAMETOOLONG, err) {
				err = linuxerr.EINVAL
			}
			return 0, err
		}
		fd.nameMu.Lock()
		fd.name = &name
		fd.nameMu.Unlock()
		return 0, nil

	default:
		return 0, linuxerr.ENOTTY
	}
}

// FDInfo writes the dma-buf lines of /proc/<pid>/fdinfo/<fd>, as
// dma_buf_show_fdinfo. The proc filesystem finds it by interface.
func (fd *bufferFD) FDInfo(buf *bytes.Buffer) {
	fmt.Fprintf(buf, "size:\t%d\n", fd.size)
	// file_count minus the reference procfs holds while reading.
	fmt.Fprintf(buf, "count:\t%d\n", fd.vfsfd.ReadRefs()-1)
	fmt.Fprintf(buf, "exp_name:\t%s\n", heapName)
	fd.nameMu.Lock()
	defer fd.nameMu.Unlock()
	if fd.name != nil {
		fmt.Fprintf(buf, "name:\t%s\n", *fd.name)
	}
}
