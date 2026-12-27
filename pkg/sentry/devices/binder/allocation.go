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
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// Ported from Linux drivers/android/binder/allocation.rs (mainline a79543c1);
// see also binder_alloc.c and binder_transaction_buffer_release in binder.c
// (v7.0).

// fileEntry is a file a transaction sends, to be installed as an fd in the
// receiver when it reads the transaction. It holds a reference on file.
type fileEntry struct {
	file         *vfs.FileDescription
	bufferOffset uint64
	closeOnFree  bool
}

// allocationInfo is AllocationInfo: what is needed to finish a buffer when it
// is freed. It is stored in the range allocator while userspace owns the
// buffer.
type allocationInfo struct {
	// offsets is the range of the buffer holding the object offsets
	// translated so far.
	hasOffsets               bool
	offsetsStart, offsetsEnd uint64
	targetNode               *nodeRef
	onewayNode               *Node
	clearOnFree              bool
	filesToTranslate         []fileEntry
	closeOnFree              []int32
}

// allocation is Allocation: a buffer of a process's receive mapping.
// free() is Rust's Drop; keepAlive() hands the buffer to userspace instead.
type allocation struct {
	offset, size uint64
	// ptr is the buffer's guest address.
	ptr     hostarch.Addr
	process *Process
	info    *allocationInfo
	// freeOnDrop is false once keepAlive handed the buffer over.
	freeOnDrop bool
	debugID    uint64
}

func newAllocation(p *Process, debugID, offset, size uint64, ptr hostarch.Addr) *allocation {
	return &allocation{process: p, debugID: debugID, offset: offset, size: size, ptr: ptr, freeOnDrop: true}
}

func (a *allocation) sizeCheck(offset, size uint64) error {
	if offset+size < offset || offset+size > a.size {
		return linuxerr.EFAULT
	}
	return nil
}

// copyInto copies size bytes from the sender's memory (r) to offset.
func (a *allocation) copyInto(r *userReader, offset, size uint64) error {
	if err := a.sizeCheck(offset, size); err != nil {
		return err
	}
	if size == 0 {
		return nil
	}
	if size > r.len() {
		return linuxerr.EFAULT
	}
	pages := a.process.mmap.pages()
	if pages == nil {
		return linuxerr.EFAULT
	}
	if err := pages.copyFromUser(r.t, r.t.MemoryManager(), a.offset+offset, r.addr, size); err != nil {
		return err
	}
	return r.skip(size)
}

func (a *allocation) read(offset, size uint64) ([]byte, error) {
	if err := a.sizeCheck(offset, size); err != nil {
		return nil, err
	}
	pages := a.process.mmap.pages()
	if pages == nil {
		return nil, linuxerr.EFAULT
	}
	b := make([]byte, size)
	if err := pages.read(a.offset+offset, b); err != nil {
		return nil, err
	}
	return b, nil
}

func (a *allocation) write(offset uint64, b []byte) error {
	if err := a.sizeCheck(offset, uint64(len(b))); err != nil {
		return err
	}
	pages := a.process.mmap.pages()
	if pages == nil {
		return linuxerr.EFAULT
	}
	return pages.write(a.offset+offset, b)
}

func (a *allocation) fillZero() error {
	pages := a.process.mmap.pages()
	if pages == nil {
		return linuxerr.EFAULT
	}
	return pages.fillZero(a.offset, a.size)
}

// keepAlive hands the buffer to userspace: it stays allocated, with its info,
// until BC_FREE_BUFFER.
func (a *allocation) keepAlive() {
	a.process.bufferMakeFreeable(a.offset, a.info)
	a.info = nil
	a.freeOnDrop = false
}

func (a *allocation) getOrInitInfo() *allocationInfo {
	if a.info == nil {
		a.info = &allocationInfo{}
	}
	return a.info
}

func (a *allocation) setInfoOffsets(start, end uint64) {
	i := a.getOrInitInfo()
	i.hasOffsets, i.offsetsStart, i.offsetsEnd = true, start, end
}

func (a *allocation) setInfoOnewayNode(n *Node) { a.getOrInitInfo().onewayNode = n }
func (a *allocation) setInfoClearOnDrop()       { a.getOrInitInfo().clearOnFree = true }
func (a *allocation) setInfoTargetNode(r *nodeRef) {
	a.getOrInitInfo().targetNode = r
}

func (a *allocation) takeOnewayNode() *Node {
	if a.info == nil {
		return nil
	}
	n := a.info.onewayNode
	a.info.onewayNode = nil
	return n
}

// infoAddFD records a file to install in the receiver at bufferOffset. file's
// reference is handed to the allocation.
func (a *allocation) infoAddFD(file *vfs.FileDescription, bufferOffset uint64, closeOnFree bool) {
	i := a.getOrInitInfo()
	i.filesToTranslate = append(i.filesToTranslate, fileEntry{file: file, bufferOffset: bufferOffset, closeOnFree: closeOnFree})
}

func (a *allocation) setInfoCloseOnFree(fds []int32) {
	a.getOrInitInfo().closeOnFree = fds
}

// translatedFds is TranslatedFds: the fds installed in the receiver for one
// transaction. Rust only reserves the numbers until commit; here the files are
// installed at once and rollback closes them again.
type translatedFds struct {
	installed   []int32
	closeOnFree []int32
}

// commit keeps the fds and returns the ones to close with the buffer.
func (f *translatedFds) commit() []int32 { return f.closeOnFree }

// rollback closes the installed fds (Rust: dropping the reservations).
func (f *translatedFds) rollback(t *kernel.Task) {
	for _, fd := range f.installed {
		closeFD(t, fd)
	}
	f.installed = nil
}

func closeFD(t *kernel.Task, fd int32) {
	if file := t.FDTable().Remove(t, fd); file != nil {
		file.DecRef(t)
	}
}

// translateFds is Allocation::translate_fds: it installs the files in t's fd
// table (O_CLOEXEC), writes the numbers into the buffer, and returns them. On
// error nothing stays installed and every file reference is gone.
func (a *allocation) translateFds(t *kernel.Task) (*translatedFds, error) {
	res := &translatedFds{}
	if a.info == nil {
		return res, nil
	}
	files := a.info.filesToTranslate
	a.info.filesToTranslate = nil
	for i, fe := range files {
		fd, err := t.NewFDFrom(0, fe.file, kernel.FDFlags{CloseOnExec: true})
		if err != nil {
			res.rollback(t)
			a.dropFiles(files[i:])
			return nil, err
		}
		// The table has its own reference now.
		fe.file.DecRef(t)
		res.installed = append(res.installed, fd)
		if err := a.write(fe.bufferOffset, le32(uint32(fd))); err != nil {
			res.rollback(t)
			a.dropFiles(files[i+1:])
			return nil, err
		}
		if fe.closeOnFree {
			res.closeOnFree = append(res.closeOnFree, fd)
		}
	}
	return res, nil
}

func (a *allocation) dropFiles(files []fileEntry) {
	ctx := a.process.k.SupervisorContext()
	for _, fe := range files {
		fe.file.DecRef(ctx)
	}
}

func (a *allocation) looperNeedReturnOnFree() bool {
	// Closing fds is task work upstream: return to userspace asap if we are.
	return a.info != nil && len(a.info.closeOnFree) > 0
}

// free is Allocation's Drop: the buffer's objects are cleaned up (references
// given back), its fds closed in t if t is in the owning process, and the buffer
// returns to the allocator. t is the task freeing it, nil if none.
func (a *allocation) free(t *kernel.Task) {
	if !a.freeOnDrop {
		return
	}
	a.freeOnDrop = false
	if info := a.info; info != nil {
		a.info = nil
		if info.onewayNode != nil {
			info.onewayNode.pendingOnewayFinished()
		}
		info.targetNode.release()
		info.targetNode = nil

		if info.hasOffsets {
			view := &allocationView{alloc: a, limit: info.offsetsStart}
			for i := info.offsetsStart; i < info.offsetsEnd; i += 8 {
				// Errors are logged upstream; nothing to do here.
				_ = view.cleanupObject(i)
			}
		}
		a.dropFiles(info.filesToTranslate)

		if t != nil && t.ThreadGroup() == a.process.tg {
			for _, fd := range info.closeOnFree {
				closeFD(t, fd)
			}
		}
		if info.clearOnFree {
			_ = a.fillZero()
		}
	}
	a.process.bufferRawFree(a.ptr)
}

// allocationView is AllocationView: reads and writes limited to the first
// limit bytes of the buffer.
type allocationView struct {
	alloc *allocation
	limit uint64
}

func (v *allocationView) read(offset, size uint64) ([]byte, error) {
	if offset+size < offset || offset+size > v.limit {
		return nil, linuxerr.EINVAL
	}
	return v.alloc.read(offset, size)
}

func (v *allocationView) write(offset uint64, b []byte) error {
	if offset+uint64(len(b)) < offset || offset+uint64(len(b)) > v.limit {
		return linuxerr.EINVAL
	}
	return v.alloc.write(offset, b)
}

func (v *allocationView) copyInto(r *userReader, offset, size uint64) error {
	if offset+size < offset || offset+size > v.limit {
		return linuxerr.EINVAL
	}
	return v.alloc.copyInto(r, offset, size)
}

// transferBinderObject is AllocationView::transfer_binder_object: it writes
// the translated object for the receiver at offset. It consumes ref.
func (v *allocationView) transferBinderObject(offset uint64, obj *linux.FlatBinderObject, strong bool, ref *nodeRef) error {
	var newobj linux.FlatBinderObject
	node := ref.node
	recv := v.alloc.process
	buf := make([]byte, linux.SizeOfFlatBinderObject)
	if node.owner == recv {
		// The receiving process owns the node, so it gets a binder object
		// (instead of a handle).
		ptr, cookie := node.getID()
		newobj.Type = linux.BINDER_TYPE_BINDER
		if !strong {
			newobj.Type = linux.BINDER_TYPE_WEAK_BINDER
		}
		newobj.Flags = obj.Flags
		newobj.Binder = ptr
		newobj.Cookie = cookie
		newobj.MarshalBytes(buf)
		if err := v.write(offset, buf); err != nil {
			ref.release()
			return err
		}
		// Increment the user ref count on the node: decremented when the
		// buffer is freed and its binder objects are cleaned up.
		node.updateRefcount(true, 1, strong)
		ref.release()
		return nil
	}
	// A different process: it gets a handle to the node.
	handle, err := recv.insertOrUpdateHandle(ref, false)
	if err != nil {
		return err
	}
	newobj.Type = linux.BINDER_TYPE_HANDLE
	if !strong {
		newobj.Type = linux.BINDER_TYPE_WEAK_HANDLE
	}
	newobj.Flags = obj.Flags
	newobj.Binder = uint64(handle)
	newobj.MarshalBytes(buf)
	if err := v.write(offset, buf); err != nil {
		// Decrement the ref count on the handle just created.
		_ = recv.updateRef(handle, false, strong)
		return linuxerr.EINVAL
	}
	return nil
}

// cleanupObject is AllocationView::cleanup_object: it gives back the
// reference held by the object whose offset is stored at indexOffset.
func (v *allocationView) cleanupObject(indexOffset uint64) error {
	raw, err := v.alloc.read(indexOffset, 8)
	if err != nil {
		return err
	}
	offset := hostarch.ByteOrder.Uint64(raw)
	hb, err := v.read(offset, linux.SizeOfBinderObjectHeader)
	if err != nil {
		return err
	}
	typ := hostarch.ByteOrder.Uint32(hb)
	switch typ {
	case linux.BINDER_TYPE_WEAK_BINDER, linux.BINDER_TYPE_BINDER:
		ob, err := v.read(offset, linux.SizeOfFlatBinderObject)
		if err != nil {
			return err
		}
		var obj linux.FlatBinderObject
		obj.UnmarshalBytes(ob)
		v.alloc.process.updateNode(obj.Binder, obj.Cookie, typ == linux.BINDER_TYPE_BINDER)
	case linux.BINDER_TYPE_WEAK_HANDLE, linux.BINDER_TYPE_HANDLE:
		ob, err := v.read(offset, linux.SizeOfFlatBinderObject)
		if err != nil {
			return err
		}
		var obj linux.FlatBinderObject
		obj.UnmarshalBytes(ob)
		return v.alloc.process.updateRef(uint32(obj.Binder), false, typ == linux.BINDER_TYPE_HANDLE)
	}
	return nil
}

// binderObject is BinderObject: one object read from the sender's data. buf
// holds its bytes, zero-extended to the largest object.
type binderObject struct {
	typ  uint32
	size uint64
	buf  [linux.SizeOfBinderBufferObject]byte
}

func binderObjectSize(typ uint32) uint64 {
	switch typ {
	case linux.BINDER_TYPE_WEAK_BINDER, linux.BINDER_TYPE_BINDER, linux.BINDER_TYPE_WEAK_HANDLE, linux.BINDER_TYPE_HANDLE:
		return linux.SizeOfFlatBinderObject
	case linux.BINDER_TYPE_FD:
		return linux.SizeOfBinderFDObject
	case linux.BINDER_TYPE_PTR:
		return linux.SizeOfBinderBufferObject
	case linux.BINDER_TYPE_FDA:
		return linux.SizeOfBinderFDArrayObject
	}
	return 0
}

// readBinderObject is BinderObject::read_from: it reads the object that starts
// at r and advances r by its size only.
func readBinderObject(r *userReader) (*binderObject, error) {
	n := r.len()
	if n > uint64(len(binderObject{}.buf)) {
		n = uint64(len(binderObject{}.buf))
	}
	peek := *r
	b, err := peek.read(n)
	if err != nil {
		return nil, err
	}
	obj := &binderObject{}
	copy(obj.buf[:], b)
	obj.typ = hostarch.ByteOrder.Uint32(obj.buf[:4])
	obj.size = binderObjectSize(obj.typ)
	if obj.size == 0 {
		return nil, linuxerr.EINVAL
	}
	// Fails if the reader does not have the object's size left. Bytes beyond
	// the object are not used again, so there is no TOCTOU on them.
	if err := r.skip(obj.size); err != nil {
		// binder_get_object: an object that does not fit is invalid.
		return nil, linuxerr.EINVAL
	}
	return obj, nil
}
