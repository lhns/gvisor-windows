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

package loop

import (
	"encoding/binary"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

// Ioctl numbers (linux/loop.h, linux/fs.h).
const (
	loopSetFD         = 0x4C00
	loopClrFD         = 0x4C01
	loopSetStatus     = 0x4C02
	loopGetStatus     = 0x4C03
	loopSetStatus64   = 0x4C04
	loopGetStatus64   = 0x4C05
	loopChangeFD      = 0x4C06
	loopSetCapacity   = 0x4C07
	loopSetDirectIO   = 0x4C08
	loopSetBlockSize  = 0x4C09
	loopConfigure     = 0x4C0A
	loopCtlAdd        = 0x4C80
	loopCtlRemove     = 0x4C81
	loopCtlGetFree    = 0x4C82
	blkROGet          = 0x125E
	blkGetSize        = 0x1260
	blkFlsBuf         = 0x1261
	blkRAGet          = 0x1263
	blkRASet          = 0x1262
	blkSSZGet         = 0x1268
	blkPBSZGet        = 0x127B
	blkGetSize64      = 0x80081272
	loopInfo64Size    = 232
	loopConfigSize    = 304
	loopConfigInfoOff = 8
)

// The loop_info64 layout, for the offsets below:
//
//	u64 lo_device, lo_inode, lo_rdevice, lo_offset, lo_sizelimit
//	u32 lo_number, lo_encrypt_type, lo_encrypt_key_size, lo_flags
//	u8  lo_file_name[64], lo_crypt_name[64], lo_encrypt_key[32]
//	u64 lo_init[2]
const (
	infoDevice     = 0
	infoInode      = 8
	infoRdevice    = 16
	infoOffset     = 24
	infoSizeLimit  = 32
	infoNumber     = 40
	infoEncType    = 44
	infoEncKeySize = 48
	infoFlags      = 52
	infoFileName   = 56
)

var le = binary.LittleEndian

// controlDevice implements vfs.Device for /dev/loop-control.
//
// +stateify savable
type controlDevice struct {
	reg *registry
}

// Open implements vfs.Device.Open.
func (c *controlDevice) Open(ctx context.Context, mnt *vfs.Mount, vfsd *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd := &controlFD{reg: c.reg}
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), mnt, vfsd, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

// +stateify savable
type controlFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	reg *registry
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *controlFD) Release(context.Context) {}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl, for LOOP_CTL_*
// (drivers/block/loop.c:loop_control_ioctl()). They need no capability; the
// device node's permissions decide who can open it. ADD and GET_FREE return the
// index, REMOVE returns 0.
func (fd *controlFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	idx := int64(args[2].Int())
	switch args[1].Uint() {
	case loopCtlAdd:
		d, err := fd.reg.add(ctx, idx)
		if err != nil {
			return 0, err
		}
		return uintptr(d.idx), nil
	case loopCtlRemove:
		if idx < 0 {
			return 0, linuxerr.EINVAL
		}
		return 0, fd.reg.remove(ctx, uint32(idx))
	case loopCtlGetFree:
		d, err := fd.reg.getFree(ctx)
		if err != nil {
			return 0, err
		}
		return uintptr(d.idx), nil
	default:
		return 0, linuxerr.ENOTTY
	}
}

// deviceFD is a file description of a loop block device.
//
// +stateify savable
type deviceFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	dev *Device
	// off is the file offset, protected by dev.mu.
	off int64
}

func (d *Device) open(ctx context.Context, mnt *vfs.Mount, vfsd *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd := &deviceFD{dev: d}
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), mnt, vfsd, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		return nil, err
	}
	d.hold()
	return &fd.vfsfd, nil
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *deviceFD) Release(ctx context.Context) {
	fd.dev.drop(ctx)
}

func (d *Device) binding() *binding {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.bound
}

// PRead implements vfs.FileDescriptionImpl.PRead.
func (fd *deviceFD) PRead(ctx context.Context, dst usermem.IOSequence, offset int64, opts vfs.ReadOptions) (int64, error) {
	if offset < 0 {
		return 0, linuxerr.EINVAL
	}
	b := fd.dev.binding()
	if b == nil || dst.NumBytes() == 0 {
		return 0, nil // an unbound device has no blocks
	}
	return dst.CopyOutFrom(ctx, readerAt{b: b, off: offset})
}

// readerAt adapts a binding to safemem for CopyOutFrom.
type readerAt struct {
	b   *binding
	off int64
}

// ReadToBlocks implements safemem.Reader.ReadToBlocks.
func (r readerAt) ReadToBlocks(dsts safemem.BlockSeq) (uint64, error) {
	var done uint64
	var buf []byte
	for !dsts.IsEmpty() {
		dst := dsts.Head()
		n := min(dst.Len(), 64<<10)
		if len(buf) < n {
			buf = make([]byte, n)
		}
		m, err := r.b.readAt(buf[:n], r.off+int64(done))
		if m > 0 {
			if _, cerr := safemem.CopySeq(safemem.BlockSeqOf(dst.TakeFirst(m)), safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf[:m]))); cerr != nil {
				return done, cerr
			}
			done += uint64(m)
			dsts = dsts.DropFirst(m)
		}
		if err != nil {
			return done, err
		}
	}
	return done, nil
}

// Read implements vfs.FileDescriptionImpl.Read.
func (fd *deviceFD) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	fd.dev.mu.Lock()
	off := fd.off
	fd.dev.mu.Unlock()
	n, err := fd.PRead(ctx, dst, off, opts)
	fd.dev.mu.Lock()
	fd.off = off + n
	fd.dev.mu.Unlock()
	return n, err
}

// PWrite implements vfs.FileDescriptionImpl.PWrite. Loop devices are
// read-only: writing is refused as writing to a read-only block device is.
func (fd *deviceFD) PWrite(ctx context.Context, src usermem.IOSequence, offset int64, opts vfs.WriteOptions) (int64, error) {
	return 0, linuxerr.EPERM
}

// Write implements vfs.FileDescriptionImpl.Write.
func (fd *deviceFD) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	return 0, linuxerr.EPERM
}

// Seek implements vfs.FileDescriptionImpl.Seek.
func (fd *deviceFD) Seek(ctx context.Context, offset int64, whence int32) (int64, error) {
	fd.dev.mu.Lock()
	defer fd.dev.mu.Unlock()
	switch whence {
	case linux.SEEK_SET:
	case linux.SEEK_CUR:
		offset += fd.off
	case linux.SEEK_END:
		size := int64(0)
		if b := fd.dev.bound; b != nil {
			size = int64(b.size)
		}
		offset += size
	default:
		return 0, linuxerr.EINVAL
	}
	if offset < 0 {
		return 0, linuxerr.EINVAL
	}
	fd.off = offset
	return offset, nil
}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl.
func (fd *deviceFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	t := kernel.TaskFromContext(ctx)
	if t == nil {
		return 0, linuxerr.EINVAL
	}
	d := fd.dev
	arg := args[2]
	switch req := args[1].Uint(); req {
	case loopConfigure:
		var raw [loopConfigSize]byte
		if _, err := t.CopyInBytes(arg.Pointer(), raw[:]); err != nil {
			return 0, err
		}
		return 0, d.configure(ctx, t, int32(le.Uint32(raw[0:])), le.Uint32(raw[4:]), raw[loopConfigInfoOff:loopConfigInfoOff+loopInfo64Size])
	case loopSetFD:
		// The legacy way: the flags and the offsets come with a later
		// LOOP_SET_STATUS64.
		return 0, d.configure(ctx, t, arg.Int(), 0, nil)
	case loopClrFD:
		return 0, d.clear(ctx)
	case loopSetStatus64:
		// drivers/block/loop.c:lo_ioctl(): a device opened read-only needs
		// capable(CAP_SYS_ADMIN), in the initial user namespace.
		if !fd.vfsfd.IsWritable() && !t.Credentials().HasRootCapability(linux.CAP_SYS_ADMIN) {
			return 0, linuxerr.EPERM
		}
		var raw [loopInfo64Size]byte
		if _, err := t.CopyInBytes(arg.Pointer(), raw[:]); err != nil {
			return 0, err
		}
		return 0, d.setStatus(ctx, t, raw[:])
	case loopGetStatus64:
		raw, err := d.getStatus()
		if err != nil {
			return 0, err
		}
		_, err = t.CopyOutBytes(arg.Pointer(), raw[:])
		return 0, err
	case loopSetBlockSize:
		if !fd.vfsfd.IsWritable() && !t.Credentials().HasRootCapability(linux.CAP_SYS_ADMIN) {
			return 0, linuxerr.EPERM
		}
		return 0, d.setBlockSize(arg.Uint())
	case loopSetDirectIO:
		if !fd.vfsfd.IsWritable() && !t.Credentials().HasRootCapability(linux.CAP_SYS_ADMIN) {
			return 0, linuxerr.EPERM
		}
		return 0, d.setDirectIO(arg.Uint() != 0)
	case loopSetCapacity:
		if !fd.vfsfd.IsWritable() && !t.Credentials().HasRootCapability(linux.CAP_SYS_ADMIN) {
			return 0, linuxerr.EPERM
		}
		return 0, d.setCapacity(ctx)
	case loopChangeFD:
		return 0, linuxerr.EINVAL
	case blkGetSize64:
		_, err := primitive.CopyUint64Out(t, arg.Pointer(), d.sizeBytes())
		return 0, err
	case blkGetSize:
		_, err := primitive.CopyUint64Out(t, arg.Pointer(), d.sizeBytes()/512)
		return 0, err
	case blkSSZGet, blkPBSZGet:
		_, err := primitive.CopyInt32Out(t, arg.Pointer(), int32(d.Info().BlockSize))
		return 0, err
	case blkROGet:
		ro := int32(0)
		if d.Info().ReadOnly {
			ro = 1
		}
		_, err := primitive.CopyInt32Out(t, arg.Pointer(), ro)
		return 0, err
	case blkFlsBuf:
		// Nothing is cached below the page cache of the filesystem on top.
		if !t.Credentials().HasRootCapability(linux.CAP_SYS_ADMIN) {
			return 0, linuxerr.EACCES
		}
		return 0, nil
	case blkRAGet:
		_, err := primitive.CopyUint64Out(t, arg.Pointer(), uint64(d.Info().ReadAheadKB)*2)
		return 0, err
	case blkRASet:
		if !t.Credentials().HasRootCapability(linux.CAP_SYS_ADMIN) {
			return 0, linuxerr.EACCES
		}
		d.SetReadAheadKB(int(arg.Uint()) / 2)
		return 0, nil
	default:
		return 0, linuxerr.ENOTTY
	}
}

func (d *Device) sizeBytes() uint64 {
	if b := d.binding(); b != nil {
		return b.size
	}
	return 0
}

// ConfigureMMap implements vfs.FileDescriptionImpl.ConfigureMMap.
func (fd *deviceFD) ConfigureMMap(ctx context.Context, opts *memmap.MMapOpts) error {
	return linuxerr.ENODEV
}

// configure binds d to the file descriptor fdnum: LOOP_CONFIGURE
// (loop_configure()) or LOOP_SET_FD (legacy: info is nil).
func (d *Device) configure(ctx context.Context, t *kernel.Task, fdnum int32, blockSize uint32, info []byte) error {
	d.mu.Lock()
	bound := d.bound != nil
	d.mu.Unlock()
	if bound {
		return linuxerr.EBUSY
	}
	file := t.GetFile(fdnum)
	if file == nil {
		return linuxerr.EBADF
	}
	owned := true
	defer func() {
		if owned {
			file.DecRef(ctx)
		}
	}()

	st, err := file.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_TYPE | linux.STATX_SIZE | linux.STATX_INO})
	if err != nil {
		return err
	}
	if ft := linux.FileMode(st.Mode).FileType(); ft != linux.ModeRegular && ft != linux.ModeBlockDevice {
		return linuxerr.EINVAL
	}
	if blockSize != 0 && !validBlockSize(blockSize) {
		return linuxerr.EINVAL
	}
	b := &binding{
		file:      file,
		kctx:      kernel.KernelFromContext(ctx).SupervisorContext(),
		lo:        statOf(st),
		blockSize: 512,
	}
	if blockSize != 0 {
		b.blockSize = blockSize
	}
	if info != nil {
		if le.Uint32(info[infoEncType:]) != 0 || le.Uint32(info[infoEncKeySize:]) != 0 {
			return linuxerr.EINVAL
		}
		b.flags = le.Uint32(info[infoFlags:]) & configureFlags
		b.offset = le.Uint64(info[infoOffset:])
		b.sizeLimit = le.Uint64(info[infoSizeLimit:])
		copy(b.fileName[:], info[infoFileName:infoFileName+loNameSize-1])
	}
	if b.offset > 1<<62 || b.sizeLimit > 1<<62 {
		return linuxerr.EINVAL
	}
	// A device on a file that is not open for writing is read-only, as in
	// Linux. A read-only file system is all there is, so a writable device on
	// a writable file is refused rather than silently made read-only.
	if !file.IsWritable() {
		b.flags |= loFlagsReadOnly
	}
	if b.flags&loFlagsReadOnly == 0 {
		return linuxerr.EINVAL
	}
	b.size = deviceSize(st.Size, b.offset, b.sizeLimit)
	if root := t.FSContext().RootDirectory(); root.Ok() {
		b.path, _ = t.Kernel().VFS().PathnameWithDeleted(ctx, root, file.VirtualDentry())
		root.DecRef(ctx)
	}

	d.mu.Lock()
	if d.bound != nil {
		d.mu.Unlock()
		return linuxerr.EBUSY
	}
	d.bound = b
	d.diskseq.Store(d.reg.diskseq.Add(1))
	d.mu.Unlock()
	owned = false
	d.uevent(ctx, "change")
	return nil
}

// deviceSize is loop_get_size(): the file size less the offset, limited by
// sizeLimit if nonzero, in whole sectors.
func deviceSize(fileSize, offset, sizeLimit uint64) uint64 {
	var size uint64
	if fileSize > offset {
		size = fileSize - offset
	}
	if sizeLimit != 0 && sizeLimit < size {
		size = sizeLimit
	}
	return size &^ 511
}

func validBlockSize(bs uint32) bool {
	return bs >= 512 && bs <= hostarch.PageSize && bs&(bs-1) == 0
}

// clear is LOOP_CLR_FD (loop_clr_fd()). While the device is open elsewhere
// (a filesystem mounted from it counts), the unbinding is left to the last
// close, with autoclear.
func (d *Device) clear(ctx context.Context) error {
	d.mu.Lock()
	if d.bound == nil {
		d.mu.Unlock()
		return linuxerr.ENXIO
	}
	if d.openers > 1 {
		nb := *d.bound
		nb.flags |= loFlagsAutoclear
		d.bound = &nb
		d.mu.Unlock()
		return nil
	}
	old := d.unbindLocked()
	d.mu.Unlock()
	old.file.DecRef(ctx)
	d.unbound(ctx)
	return nil
}

// setStatus is LOOP_SET_STATUS64 (loop_set_status()).
func (d *Device) setStatus(ctx context.Context, t *kernel.Task, info []byte) error {
	if le.Uint32(info[infoEncType:]) != 0 || le.Uint32(info[infoEncKeySize:]) != 0 {
		return linuxerr.EINVAL
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.bound == nil {
		return linuxerr.ENXIO
	}
	nb := *d.bound
	offset, sizeLimit := le.Uint64(info[infoOffset:]), le.Uint64(info[infoSizeLimit:])
	if offset > 1<<62 || sizeLimit > 1<<62 {
		return linuxerr.EINVAL
	}
	st, err := nb.file.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_SIZE})
	if err != nil {
		return err
	}
	nb.offset, nb.sizeLimit = offset, sizeLimit
	nb.size = deviceSize(st.Size, offset, sizeLimit)
	// Only these flags are settable; read-only stays.
	nb.flags = nb.flags&^settableFlags | le.Uint32(info[infoFlags:])&settableFlags
	nb.fileName = [loNameSize]byte{}
	copy(nb.fileName[:], info[infoFileName:infoFileName+loNameSize-1])
	d.bound = &nb
	return nil
}

// getStatus is LOOP_GET_STATUS64 (loop_get_status()).
func (d *Device) getStatus() ([loopInfo64Size]byte, error) {
	var raw [loopInfo64Size]byte
	d.mu.Lock()
	b := d.bound
	d.mu.Unlock()
	if b == nil {
		return raw, linuxerr.ENXIO
	}
	le.PutUint64(raw[infoDevice:], b.lo.dev)
	le.PutUint64(raw[infoInode:], b.lo.ino)
	le.PutUint64(raw[infoRdevice:], b.lo.rdev)
	le.PutUint64(raw[infoOffset:], b.offset)
	le.PutUint64(raw[infoSizeLimit:], b.sizeLimit)
	le.PutUint32(raw[infoNumber:], d.idx)
	le.PutUint32(raw[infoFlags:], b.flags)
	copy(raw[infoFileName:], b.fileName[:])
	return raw, nil
}

// setBlockSize is LOOP_SET_BLOCK_SIZE.
func (d *Device) setBlockSize(bs uint32) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.bound == nil {
		return linuxerr.ENXIO
	}
	if !validBlockSize(bs) {
		return linuxerr.EINVAL
	}
	nb := *d.bound
	nb.blockSize = bs
	d.bound = &nb
	return nil
}

// setDirectIO is LOOP_SET_DIRECT_IO. Reads of the backing file go through the
// file description as it was opened, so the flag only has to read back.
func (d *Device) setDirectIO(on bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.bound == nil {
		return linuxerr.ENXIO
	}
	nb := *d.bound
	if on {
		nb.flags |= loFlagsDirectIO
	} else {
		nb.flags &^= loFlagsDirectIO
	}
	d.bound = &nb
	return nil
}

// setCapacity is LOOP_SET_CAPACITY: it re-reads the size of the backing file.
func (d *Device) setCapacity(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.bound == nil {
		return linuxerr.ENXIO
	}
	nb := *d.bound
	st, err := nb.file.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_SIZE})
	if err != nil {
		return err
	}
	nb.size = deviceSize(st.Size, nb.offset, nb.sizeLimit)
	d.bound = &nb
	return nil
}
