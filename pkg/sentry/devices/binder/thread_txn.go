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
)

// Ported from Linux drivers/android/binder/thread.rs (mainline a79543c1): the
// transaction half of Thread (copy_transaction_data, translate_object,
// scatter-gather, the transaction, reply and oneway paths); see also
// binder_transaction in binder.c (v7.0).

// sgState is ScatterGatherState: the PTR buffers of a transaction, copied
// after the offsets array with their fixups.
type sgState struct {
	unused    unusedBufferSpace
	entries   []*sgEntry
	ancestors []int
}

type sgEntry struct {
	objIndex       uint64
	offset         uint64
	senderUaddr    uint64
	length         uint64
	fixupMinOffset uint64
	fixups         []pointerFixup
}

// pointerFixup is PointerFixupEntry: either a pointer to write at targetOffset
// or a range (an fd array) to skip.
type pointerFixup struct {
	isSkip       bool
	pointerValue uint64
	skip         uint64
	targetOffset uint64
}

type parentFixupInfo struct {
	parentSgIndex int
	numAncestors  int
	newMinOffset  uint64
	targetOffset  uint64
}

func (s *sgState) validateParentFixup(parent, parentOffset, length uint64) (parentFixupInfo, error) {
	// Using the last match keeps this linear.
	ancestorsI := -1
	for i := len(s.ancestors) - 1; i >= 0; i-- {
		if s.entries[s.ancestors[i]].objIndex == parent {
			ancestorsI = i
			break
		}
	}
	if ancestorsI < 0 {
		return parentFixupInfo{}, linuxerr.EINVAL
	}
	sgIdx := s.ancestors[ancestorsI]
	e := s.entries[sgIdx]
	if e.fixupMinOffset > parentOffset {
		return parentFixupInfo{}, linuxerr.EINVAL
	}
	newMin := parentOffset + length
	if newMin < parentOffset || newMin > e.length {
		return parentFixupInfo{}, linuxerr.EINVAL
	}
	target := e.offset + parentOffset
	if target < e.offset {
		return parentFixupInfo{}, linuxerr.EINVAL
	}
	return parentFixupInfo{parentSgIndex: sgIdx, numAncestors: ancestorsI + 1, newMinOffset: newMin, targetOffset: target}, nil
}

// unusedBufferSpace is UnusedBufferSpace: the part of the buffer after the
// offsets, handed out in 8-byte aligned chunks to PTR objects.
type unusedBufferSpace struct {
	offset, limit uint64
}

func (u *unusedBufferSpace) claimNext(size uint64) (uint64, error) {
	size, ok := ptrAlign(size)
	if !ok {
		return 0, linuxerr.EINVAL
	}
	newOffset := u.offset + size
	if newOffset < u.offset || newOffset > u.limit {
		return 0, linuxerr.EINVAL
	}
	off := u.offset
	u.offset = newOffset
	return off, nil
}

// translateObject is Thread::translate_object: it translates one object of a
// transaction (offset in the buffer) for the receiver whose buffer view is.
func (th *Thread) translateObject(t *kernel.Task, objIndex, offset uint64, o *binderObject, view *allocationView, allowFDs bool, sg *sgState) error {
	switch o.typ {
	case linux.BINDER_TYPE_BINDER, linux.BINDER_TYPE_WEAK_BINDER:
		var obj linux.FlatBinderObject
		obj.UnmarshalBytes(o.buf[:])
		strong := o.typ == linux.BINDER_TYPE_BINDER
		ref, err := th.process.getNode(obj.Binder, obj.Cookie, obj.Flags, strong, th)
		if err != nil {
			return err
		}
		return view.transferBinderObject(offset, &obj, strong, ref)

	case linux.BINDER_TYPE_HANDLE, linux.BINDER_TYPE_WEAK_HANDLE:
		var obj linux.FlatBinderObject
		obj.UnmarshalBytes(o.buf[:])
		strong := o.typ == linux.BINDER_TYPE_HANDLE
		ref, err := th.process.getNodeFromHandle(uint32(obj.Binder), strong)
		if err != nil {
			return err
		}
		return view.transferBinderObject(offset, &obj, strong, ref)

	case linux.BINDER_TYPE_FD:
		if !allowFDs {
			return linuxerr.EPERM
		}
		fd := int32(hostarch.ByteOrder.Uint32(o.buf[8:12]))
		cookie := hostarch.ByteOrder.Uint64(o.buf[16:24])
		file := t.GetFile(fd)
		if file == nil {
			return linuxerr.EBADF
		}
		// The fd number is overwritten with the installed fd when the
		// receiver reads the transaction.
		w := make([]byte, linux.SizeOfBinderFDObject)
		hostarch.ByteOrder.PutUint32(w[0:], linux.BINDER_TYPE_FD)
		hostarch.ByteOrder.PutUint32(w[8:], 0xffffffff)
		hostarch.ByteOrder.PutUint64(w[16:], cookie)
		if err := view.write(offset, w); err != nil {
			file.DecRef(t)
			return err
		}
		view.alloc.infoAddFD(file, offset+8, false)
		return nil

	case linux.BINDER_TYPE_PTR:
		var obj linux.BinderBufferObject
		obj.UnmarshalBytes(o.buf[:])
		allocOffset, err := sg.unused.claimNext(obj.Length)
		if err != nil {
			return err
		}
		sgIdx := len(sg.entries)
		sg.entries = append(sg.entries, &sgEntry{
			objIndex:    objIndex,
			offset:      allocOffset,
			senderUaddr: obj.Buffer,
			length:      obj.Length,
		})
		bufferPtrInUserSpace := uint64(view.alloc.ptr) + allocOffset

		if obj.Flags&linux.BINDER_BUFFER_FLAG_HAS_PARENT == 0 {
			sg.ancestors = append(sg.ancestors[:0], sgIdx)
		} else {
			// Another buffer also has a pointer to this buffer, and that
			// pointer needs a fixup too.
			info, err := sg.validateParentFixup(obj.Parent, obj.ParentOffset, 8)
			if err != nil {
				return err
			}
			sg.ancestors = append(sg.ancestors[:info.numAncestors], sgIdx)
			parent := sg.entries[info.parentSgIndex]
			parent.fixupMinOffset = info.newMinOffset
			parent.fixups = append(parent.fixups, pointerFixup{pointerValue: bufferPtrInUserSpace, targetOffset: info.targetOffset})
		}
		out := linux.BinderBufferObject{
			Type:         linux.BINDER_TYPE_PTR,
			Flags:        obj.Flags,
			Buffer:       bufferPtrInUserSpace,
			Length:       obj.Length,
			Parent:       obj.Parent,
			ParentOffset: obj.ParentOffset,
		}
		w := make([]byte, linux.SizeOfBinderBufferObject)
		out.MarshalBytes(w)
		return view.write(offset, w)

	case linux.BINDER_TYPE_FDA:
		if !allowFDs {
			return linuxerr.EPERM
		}
		var obj linux.BinderFDArrayObject
		obj.UnmarshalBytes(o.buf[:])
		if obj.NumFDs > ^uint64(0)/4 {
			return linuxerr.EINVAL
		}
		fdsLen := obj.NumFDs * 4
		if obj.ParentOffset%4 != 0 {
			// FDA parent offset not aligned.
			return linuxerr.EINVAL
		}
		info, err := sg.validateParentFixup(obj.Parent, obj.ParentOffset, fdsLen)
		if err != nil {
			return err
		}
		sg.ancestors = sg.ancestors[:info.numAncestors]
		parent := sg.entries[info.parentSgIndex]
		if parent.senderUaddr%4 != 0 {
			// FDA parent buffer not aligned.
			return linuxerr.EINVAL
		}
		parent.fixupMinOffset = info.newMinOffset
		parent.fixups = append(parent.fixups, pointerFixup{isSkip: true, skip: fdsLen, targetOffset: info.targetOffset})
		fdaUaddr := parent.senderUaddr + obj.ParentOffset
		if fdaUaddr < parent.senderUaddr {
			return linuxerr.EINVAL
		}
		r := newUserReader(t, hostarch.Addr(fdaUaddr), fdsLen)
		fdaBytes, err := r.read(fdsLen)
		if err != nil {
			return err
		}
		for i := uint64(0); i < fdsLen; i += 4 {
			fd := int32(hostarch.ByteOrder.Uint32(fdaBytes[i:]))
			file := t.GetFile(fd)
			if file == nil {
				return linuxerr.EBADF
			}
			view.alloc.infoAddFD(file, info.targetOffset+i, true)
		}
		out := linux.BinderFDArrayObject{
			Type:         linux.BINDER_TYPE_FDA,
			NumFDs:       obj.NumFDs,
			Parent:       obj.Parent,
			ParentOffset: obj.ParentOffset,
		}
		w := make([]byte, linux.SizeOfBinderFDArrayObject)
		out.MarshalBytes(w)
		return view.write(offset, w)
	}
	return linuxerr.EINVAL
}

// applySg is Thread::apply_sg: it copies the PTR buffers into the allocation,
// writing the pointer fixups and leaving the fd arrays (filled in when the
// receiver installs the fds).
func (th *Thread) applySg(t *kernel.Task, alloc *allocation, sg *sgState) error {
	for _, e := range sg.entries {
		endOfPreviousFixup := e.offset
		offsetEnd := e.offset + e.length
		if offsetEnd < e.offset {
			return linuxerr.EINVAL
		}
		r := newUserReader(t, hostarch.Addr(e.senderUaddr), e.length)
		for _, f := range e.fixups {
			fixupLen := uint64(8)
			if f.isSkip {
				fixupLen = f.skip
			}
			targetEnd := f.targetOffset + fixupLen
			if targetEnd < f.targetOffset {
				return linuxerr.EINVAL
			}
			if f.targetOffset < endOfPreviousFixup || offsetEnd < targetEnd {
				// Fixups out of bounds.
				return linuxerr.EINVAL
			}
			if err := alloc.copyInto(r, endOfPreviousFixup, f.targetOffset-endOfPreviousFixup); err != nil {
				return err
			}
			if !f.isSkip {
				if err := alloc.write(f.targetOffset, le64(f.pointerValue)); err != nil {
					return err
				}
			}
			if err := r.skip(fixupLen); err != nil {
				return err
			}
			endOfPreviousFixup = targetEnd
		}
		if err := alloc.copyInto(r, endOfPreviousFixup, offsetEnd-endOfPreviousFixup); err != nil {
			return err
		}
	}
	return nil
}

// copyTransactionData is Thread::copy_transaction_data: it allocates the
// buffer in to's mapping and copies the transaction in, translating objects.
// On error the buffer is freed.
//
// A node with FLAT_BINDER_FLAG_TXN_SECURITY_CTX needs a security context,
// which only an LSM provides: without one the transaction fails (what Rust
// does when SecurityCtx::from_secid fails).
func (th *Thread) copyTransactionData(t *kernel.Task, to *Process, info *transactionInfo, debugID uint64, allowFDs, txnSecurityCtx bool) (alloc *allocation, err error) {
	if txnSecurityCtx {
		return nil, linuxerr.EOPNOTSUPP
	}
	dataSize := info.dataSize
	alignedDataSize, ok := ptrAlign(dataSize)
	if !ok {
		return nil, linuxerr.EINVAL
	}
	offsetsSize := info.offsetsSize
	buffersSize := info.buffersSize
	if offsetsSize%8 != 0 || buffersSize%8 != 0 {
		return nil, linuxerr.EINVAL
	}
	total := alignedDataSize + offsetsSize
	if total < alignedDataSize {
		return nil, linuxerr.ENOMEM
	}
	total += buffersSize
	if total < buffersSize {
		return nil, linuxerr.ENOMEM
	}
	// At least 8 bytes are allocated.
	total = max(total, 8)
	alloc, err = to.bufferAlloc(debugID, total, info)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			alloc.free(nil)
			alloc = nil
		}
	}()

	buffer := newUserReader(t, info.dataPtr, dataSize)
	var endOfPreviousObject uint64
	var sg *sgState

	// Copy the offsets, if any, and the objects they point at.
	if offsetsSize > 0 {
		offsets := newUserReader(t, info.offsetsPtr, offsetsSize)
		offsetsStart := alignedDataSize
		offsetsEnd := alignedDataSize + offsetsSize
		sg = &sgState{unused: unusedBufferSpace{offset: offsetsEnd, limit: offsetsEnd + buffersSize}}
		view := &allocationView{alloc: alloc, limit: dataSize}
		var index uint64
		for indexOffset := offsetsStart; indexOffset < offsetsEnd; indexOffset += 8 {
			offset, rerr := offsets.readU64()
			if rerr != nil {
				return alloc, rerr
			}
			if werr := alloc.write(indexOffset, le64(offset)); werr != nil {
				return alloc, werr
			}
			// The C driver (the native control) fails offsets that go backwards or
			// past the data with EFAULT ("invalid data ptr"; Rust says EINVAL),
			// unaligned offsets and bad objects with EINVAL.
			if offset != endOfPreviousObject && (endOfPreviousObject > offset || offset > dataSize) {
				return alloc, linuxerr.EFAULT
			}
			// Copy the data between two objects.
			if endOfPreviousObject < offset {
				if cerr := view.copyInto(buffer, endOfPreviousObject, offset-endOfPreviousObject); cerr != nil {
					return alloc, cerr
				}
			}
			if offset%4 != 0 {
				return alloc, linuxerr.EINVAL
			}
			obj, oerr := readBinderObject(buffer)
			if oerr != nil {
				return alloc, oerr
			}
			if terr := th.translateObject(t, index, offset, obj, view, allowFDs, sg); terr != nil {
				return alloc, terr
			}
			endOfPreviousObject = offset + obj.size
			// Update the range of offsets whose objects need cleaning up.
			alloc.setInfoOffsets(offsetsStart, indexOffset+8)
			index++
		}
	}

	// Copy the remaining raw data.
	if endOfPreviousObject > dataSize {
		return alloc, linuxerr.EINVAL
	}
	if cerr := alloc.copyInto(buffer, endOfPreviousObject, dataSize-endOfPreviousObject); cerr != nil {
		return alloc, cerr
	}
	if sg != nil {
		if aerr := th.applySg(t, alloc, sg); aerr != nil {
			return alloc, aerr
		}
	}
	return alloc, nil
}

// readTransactionInfo is Thread::read_transaction_info.
func (th *Thread) readTransactionInfo(cmd uint32, r *userReader, info *transactionInfo) error {
	var td linux.BinderTransactionData
	var buffersSize uint64
	switch cmd {
	case linux.BC_TRANSACTION, linux.BC_REPLY:
		b, err := r.read(linux.SizeOfBinderTransactionData)
		if err != nil {
			return err
		}
		td.UnmarshalBytes(b)
	case linux.BC_TRANSACTION_SG, linux.BC_REPLY_SG:
		b, err := r.read(linux.SizeOfBinderTransactionDataSg)
		if err != nil {
			return err
		}
		var sg linux.BinderTransactionDataSg
		sg.UnmarshalBytes(b)
		td, buffersSize = sg.TransactionData, sg.BuffersSize
	default:
		return linuxerr.EINVAL
	}
	info.isReply = cmd == linux.BC_REPLY || cmd == linux.BC_REPLY_SG
	info.fromPID = th.process.pid
	info.code = td.Code
	info.flags = td.Flags
	info.dataPtr = hostarch.Addr(td.DataBuffer)
	info.dataSize = td.DataSize
	info.offsetsPtr = hostarch.Addr(td.DataOffsets)
	info.offsetsSize = td.OffsetsSize
	info.buffersSize = buffersSize
	info.targetHandle = uint32(td.Target)
	info.debugID = nextDebugID()
	return nil
}

// transaction is Thread::transaction: BC_TRANSACTION[_SG] and BC_REPLY[_SG].
// Errors of the transaction itself go to the thread as BR_ codes; the returned
// error fails the ioctl.
func (th *Thread) transaction(t *kernel.Task, cmd uint32, r *userReader) error {
	var info transactionInfo
	if err := th.readTransactionInfo(cmd, r, &info); err != nil {
		return err
	}
	th.clearExtendedError(info.debugID)

	var ret error
	switch {
	case info.isReply:
		ret = th.replyInner(t, &info)
	case info.isOneway():
		ret = th.onewayTransactionInner(t, &info)
	default:
		ret = th.transactionInner(t, &info)
	}

	// A transaction that failed with an error returned to the caller.
	if ret != nil {
		be := toBinderError(ret)
		th.pushReturnWork(be.reply)
		th.mu.Lock()
		th.inner.extendedError = linux.BinderExtendedError{ID: uint32(info.debugID), Command: be.reply, Param: -errnoOf(be.source)}
		th.mu.Unlock()
	}
	return nil
}

// targetNode is getTransactionNode plus the C driver's check that the target's
// process is alive (binder_get_node_refs_for_txn: a dead reply with -EINVAL).
func (th *Thread) targetNode(info *transactionInfo) (*nodeRef, error) {
	ref, err := th.process.getTransactionNode(info.targetHandle)
	if err != nil {
		return nil, err
	}
	o := ref.node.owner
	o.mu.Lock()
	dead := o.isDead
	o.mu.Unlock()
	if dead {
		ref.release()
		return nil, newDeadWith(linuxerr.EINVAL)
	}
	return ref, nil
}

func (th *Thread) transactionInner(t *kernel.Task, info *transactionInfo) error {
	ref, err := th.targetNode(info)
	if err != nil {
		return err
	}
	top, err := th.topOfTransactionStack()
	if err != nil {
		ref.release()
		return err
	}
	completion := newDeliverCode(linux.BR_TRANSACTION_COMPLETE)
	tx, err := newTransaction(t, ref, top, th, info)
	if err != nil {
		return err
	}

	// Check that the transaction stack has not changed meanwhile, then update
	// it with the new transaction.
	th.mu.Lock()
	if !tx.isStackedOn(th.inner.currentTransaction) {
		th.mu.Unlock()
		tx.drop()
		return linuxerr.EINVAL
	}
	th.inner.currentTransaction = tx
	// The completion is pushed deferred, so that the thread waits for the reply
	// before returning to userspace.
	th.inner.pushWorkDeferred(completion)
	th.mu.Unlock()

	if err := tx.submit(info); err != nil {
		completion.skip.Store(true)
		th.mu.Lock()
		th.inner.currentTransaction = tx.fromParent
		th.mu.Unlock()
		return err
	}
	return nil
}

func (th *Thread) replyInner(t *kernel.Task, info *transactionInfo) error {
	th.mu.Lock()
	orig, err := th.inner.popTransactionToReply(th)
	th.mu.Unlock()
	if err != nil {
		// Reply with no (or a bad) transaction stack.
		return err
	}
	if !orig.from.isCurrentTransaction(orig) {
		// Reply with a bad transaction stack.
		return linuxerr.EINVAL
	}

	// The transaction must complete even if the reply cannot be built.
	if err := th.sendReply(t, info, orig); err != nil {
		be := toBinderError(err)
		// Only BR_TRANSACTION_COMPLETE goes to the caller; the sender is told
		// that the transaction ended, with an error.
		th.pushReturnWork(linux.BR_TRANSACTION_COMPLETE)
		ee := linux.BinderExtendedError{ID: uint32(info.debugID), Command: be.reply, Param: -errnoOf(be.source)}
		orig.from.deliverReply(nil, replyFailed, orig, &ee)
	}
	return nil
}

// sendReply builds the reply to orig and delivers it.
func (th *Thread) sendReply(t *kernel.Task, info *transactionInfo, orig *Transaction) error {
	completion := newDeliverCode(linux.BR_TRANSACTION_COMPLETE)
	process := orig.from.process
	allowFDs := orig.flags&linux.TF_ACCEPT_FDS != 0
	reply, err := newReply(t, th, process, info, allowFDs)
	if err != nil {
		return err
	}
	th.mu.Lock()
	if info.flags&linux.TF_DEFER_COMPLETE != 0 {
		// Pushed deferred, so that a read can wait for the next incoming
		// transaction without a userspace roundtrip.
		th.inner.pushWorkDeferred(completion)
	} else {
		// Not waking the thread: this is a reply to the current thread.
		th.inner.pushWork(completion)
	}
	th.mu.Unlock()
	if info.flags&linux.TF_DEFER_COMPLETE == 0 {
		th.process.notifyPoll()
	}
	orig.from.deliverReply(reply, 0, orig, nil)
	return nil
}

func (th *Thread) onewayTransactionInner(t *kernel.Task, info *transactionInfo) error {
	ref, err := th.targetNode(info)
	if err != nil {
		return err
	}
	tx, err := newTransaction(t, ref, nil, th, info)
	if err != nil {
		return err
	}
	code := uint32(linux.BR_TRANSACTION_COMPLETE)
	if th.process.isOnewaySpamDetectionEnabled() && info.onewaySpamSuspect {
		code = linux.BR_ONEWAY_SPAM_SUSPECT
	}
	completion := newDeliverCode(code)
	// Not waking the thread: this is a reply to the current thread.
	th.mu.Lock()
	th.inner.pushWork(completion)
	th.mu.Unlock()
	if err := tx.submit(info); err != nil {
		completion.skip.Store(true)
		return err
	}
	th.process.notifyPoll()
	return nil
}
