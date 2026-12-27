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

package ebpffd

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// MapFD is a file description of a map (the anon inode "bpf-map" of
// kernel/bpf/syscall.c, bpf_map_fops). Its access mode is that of the fd:
// BPF_F_RDONLY and BPF_F_WRONLY at creation, or file_flags of OBJ_GET.
type MapFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.LockFD

	// obj holds a reference for the life of the fd.
	obj *Map
}

var _ vfs.FileDescriptionImpl = (*MapFD)(nil)

// NewMapFD returns a close-on-exec-capable file description of obj with the
// given access mode (O_RDONLY, O_WRONLY or O_RDWR). It takes its own
// reference on obj.
func NewMapFD(ctx context.Context, vfsObj *vfs.VirtualFilesystem, accMode uint32, obj *Map) (*vfs.FileDescription, error) {
	fd := &MapFD{obj: obj}
	fd.LockFD.Init(vfsObj.AnonFileLocks())
	vd := vfsObj.NewAnonVirtualDentry("bpf-map")
	defer vd.DecRef(ctx)
	if err := fd.vfsfd.Init(fd, accMode, auth.CredentialsFromContext(ctx), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		DenyPRead:         true,
		DenyPWrite:        true,
	}); err != nil {
		return nil, err
	}
	obj.IncRef()
	return &fd.vfsfd, nil
}

// Map returns the map object.
func (fd *MapFD) Map() *Map { return fd.obj }

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *MapFD) Release(ctx context.Context) {
	fd.obj.DecRef(ctx)
}

// Read implements vfs.FileDescriptionImpl.Read (bpf_dummy_read).
func (*MapFD) Read(context.Context, usermem.IOSequence, vfs.ReadOptions) (int64, error) {
	return 0, linuxerr.EINVAL
}

// Write implements vfs.FileDescriptionImpl.Write (bpf_dummy_write).
func (*MapFD) Write(context.Context, usermem.IOSequence, vfs.WriteOptions) (int64, error) {
	return 0, linuxerr.EINVAL
}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (*MapFD) Epollable() bool { return true }

// Readiness implements waiter.Waitable.Readiness: a ring buffer is readable
// with a committed record; any other map has no poll operation and reports
// EPOLLERR (bpf_map_poll).
func (fd *MapFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	rb := fd.obj.rb
	if rb == nil {
		return waiter.EventErr
	}
	if rb.ring.Readable() {
		return mask & waiter.ReadableEvents
	}
	return 0
}

// EventRegister implements waiter.Waitable.EventRegister.
func (fd *MapFD) EventRegister(e *waiter.Entry) error {
	if rb := fd.obj.rb; rb != nil {
		rb.queue.EventRegister(e)
	}
	return nil
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (fd *MapFD) EventUnregister(e *waiter.Entry) {
	if rb := fd.obj.rb; rb != nil {
		rb.queue.EventUnregister(e)
	}
}

// ConfigureMMap implements vfs.FileDescriptionImpl.ConfigureMMap
// (bpf_map_mmap and ringbuf_map_mmap_kern).
func (fd *MapFD) ConfigureMMap(ctx context.Context, opts *memmap.MMapOpts) error {
	rb := fd.obj.rb
	if rb == nil {
		// Only ring buffers are mappable here. A plain ARRAY is EINVAL
		// without BPF_F_MMAPABLE, as in array_map_mmap; the rest has no
		// map_mmap operation.
		spec := fd.obj.m.Spec()
		if spec.Type == linux.BPF_MAP_TYPE_ARRAY && spec.Flags&linux.BPF_F_MMAPABLE == 0 {
			return linuxerr.EINVAL
		}
		return linuxerr.ENOTSUPP
	}
	// do_mmap drops VM_SHARED for a read-only file; the map then refuses.
	if !fd.vfsfd.IsWritable() {
		if opts.Perms.Write {
			return linuxerr.EACCES
		}
		return linuxerr.EINVAL
	}
	if opts.Private {
		return linuxerr.EINVAL
	}
	pg := uint64(hostarch.PageSize)
	if opts.Offset%pg != 0 {
		return linuxerr.EINVAL
	}
	length := (opts.Length + pg - 1) &^ (pg - 1)
	m := &mappable{rb: rb}
	if opts.Offset+length > m.totalSize() {
		return linuxerr.EINVAL
	}
	if err := checkWritable(opts.Perms.Write, opts.Offset, length); err != nil {
		return err
	}
	// VM_MAYWRITE and VM_MAYEXEC are dropped: a mapping that is not writable
	// now never becomes so (mprotect, /proc/pid/mem, process_vm_writev).
	opts.MaxPerms.Write = opts.MaxPerms.Write && opts.Perms.Write
	opts.MaxPerms.Execute = false
	return vfs.GenericConfigureMMap(&fd.vfsfd, m, opts)
}
