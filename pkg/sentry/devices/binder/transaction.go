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
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sync"
)

// Ported from Linux drivers/android/binder/transaction.rs (mainline a79543c1);
// see also binder_transaction in binder.c (v7.0). The transaction log and the
// netlink reports are not ported.

// transactionInfo is TransactionInfo: the parsed BC_TRANSACTION[_SG]/BC_REPLY.
type transactionInfo struct {
	// fromPID is the sender process's tgid in the root PID namespace.
	fromPID           int32
	code              uint32
	flags             uint32
	dataPtr           hostarch.Addr
	dataSize          uint64
	offsetsPtr        hostarch.Addr
	offsetsSize       uint64
	buffersSize       uint64
	targetHandle      uint32
	onewaySpamSuspect bool
	isReply           bool
	debugID           uint64
}

func (i *transactionInfo) isOneway() bool { return i.flags&linux.TF_ONE_WAY != 0 }

// Transaction is a transaction (or reply) on its way to the receiver, or being
// handled by it. Rust's Drop is drop(): it frees the buffer.
type Transaction struct {
	debugID uint64
	// targetNode is nil for a reply.
	targetNode *Node
	// fromParent is the transaction the sender was handling, if any: the
	// transaction stack is the chain of fromParent links.
	fromParent *Transaction
	from       *Thread
	to         *Process

	mu sync.Mutex
	// allocation is the buffer; nil once handed to userspace or freed.
	allocation *allocation

	isOutstanding atomic.Bool
	code          uint32
	flags         uint32
	dataSize      uint64
	offsetsSize   uint64
	dataAddress   hostarch.Addr
	// senderEuid is the sender's euid, mapped to the receiver's user namespace
	// when the receiver reads.
	senderEuid auth.KUID
}

// newTransaction is Transaction::new. It consumes ref (also on error).
func newTransaction(t *kernel.Task, ref *nodeRef, fromParent *Transaction, from *Thread, info *transactionInfo) (*Transaction, error) {
	allowFDs := ref.node.flags&linux.FLAT_BINDER_FLAG_ACCEPTS_FDS != 0
	txnSecurityCtx := ref.node.flags&linux.FLAT_BINDER_FLAG_TXN_SECURITY_CTX != 0
	to := ref.node.owner
	alloc, err := from.copyTransactionData(t, to, info, info.debugID, allowFDs, txnSecurityCtx)
	if err != nil {
		ref.release()
		return nil, err
	}
	if info.isOneway() {
		if fromParent != nil {
			// A oneway transaction should not be in a transaction stack.
			alloc.free(nil)
			ref.release()
			return nil, linuxerr.EINVAL
		}
		alloc.setInfoOnewayNode(ref.node)
	}
	if info.flags&linux.TF_CLEAR_BUF != 0 {
		alloc.setInfoClearOnDrop()
	}
	target := ref.node
	alloc.setInfoTargetNode(ref)
	return &Transaction{
		debugID:     info.debugID,
		targetNode:  target,
		fromParent:  fromParent,
		from:        from,
		to:          to,
		allocation:  alloc,
		code:        info.code,
		flags:       info.flags,
		dataSize:    info.dataSize,
		offsetsSize: info.offsetsSize,
		dataAddress: alloc.ptr,
		senderEuid:  t.Credentials().EffectiveKUID,
	}, nil
}

// newReply is Transaction::new_reply.
func newReply(t *kernel.Task, from *Thread, to *Process, info *transactionInfo, allowFDs bool) (*Transaction, error) {
	alloc, err := from.copyTransactionData(t, to, info, info.debugID, allowFDs, false)
	if err != nil {
		return nil, err
	}
	if info.flags&linux.TF_CLEAR_BUF != 0 {
		alloc.setInfoClearOnDrop()
	}
	return &Transaction{
		debugID:     info.debugID,
		from:        from,
		to:          to,
		allocation:  alloc,
		code:        info.code,
		flags:       info.flags,
		dataSize:    info.dataSize,
		offsetsSize: info.offsetsSize,
		dataAddress: alloc.ptr,
		senderEuid:  t.Credentials().EffectiveKUID,
	}, nil
}

func (tx *Transaction) isOneway() bool { return tx.flags&linux.TF_ONE_WAY != 0 }

// isStackedOn is Transaction::is_stacked_on.
func (tx *Transaction) isStackedOn(next *Transaction) bool { return tx.fromParent == next }

// findTargetThread is Transaction::find_target_thread: the thread of the
// receiving process that is waiting for a reply further down the stack.
func (tx *Transaction) findTargetThread() *Thread {
	for it := tx.fromParent; it != nil; it = it.fromParent {
		if it.from.process == tx.to {
			return it.from
		}
	}
	return nil
}

// findFrom is Transaction::find_from: the transaction below tx that thread sent.
func (tx *Transaction) findFrom(th *Thread) *Transaction {
	for it := tx.fromParent; it != nil; it = it.fromParent {
		if it.from == th {
			return it
		}
	}
	return nil
}

// setOutstandingLocked is Transaction::set_outstanding; to.mu is held.
func (tx *Transaction) setOutstandingLocked(p *Process) {
	if !tx.isOutstanding.Load() {
		tx.isOutstanding.Store(true)
		p.addOutstandingTxnLocked()
	}
}

func (tx *Transaction) setOutstanding(p *Process) {
	p.mu.Lock()
	tx.setOutstandingLocked(p)
	p.mu.Unlock()
}

func (tx *Transaction) dropOutstandingTxn() {
	if tx.isOutstanding.Load() {
		tx.isOutstanding.Store(false)
		tx.to.dropOutstandingTxn()
	}
}

// takeAllocation removes the buffer from the transaction.
func (tx *Transaction) takeAllocation() *allocation {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	a := tx.allocation
	tx.allocation = nil
	return a
}

// drop is Rust's Drop of a Transaction that was not delivered: its buffer is
// freed (giving back every reference) and its outstanding count dropped.
func (tx *Transaction) drop() {
	if a := tx.takeAllocation(); a != nil {
		a.free(nil)
	}
	tx.dropOutstandingTxn()
}

// submit is Transaction::submit: it queues the transaction to its receiver. On
// error the transaction was dropped.
func (tx *Transaction) submit(info *transactionInfo) error {
	p := tx.to
	p.mu.Lock()
	tx.setOutstandingLocked(p)

	if tx.isOneway() && tx.targetNode != nil {
		if err := tx.targetNode.submitOnewayLocked(tx); err != nil {
			p.mu.Unlock()
			tx.drop()
			return toDeadParam(err)
		}
		p.mu.Unlock()
		return nil
	}

	var err error
	if th := tx.findTargetThread(); th != nil {
		if !th.pushWork(tx) {
			err = newDead()
		}
	} else {
		err = p.pushWorkLocked(tx)
	}
	p.mu.Unlock()
	if err != nil {
		tx.drop()
		return toDeadParam(err)
	}
	return nil
}

// toDeadParam gives a dead reply the -EINVAL extended error param the C
// driver reports for a dead target.
func toDeadParam(err error) error {
	if be, ok := err.(*binderError); ok && be.reply == linux.BR_DEAD_REPLY && be.source == nil {
		return newDeadWith(linuxerr.EINVAL)
	}
	return err
}

// prepareFileList is Transaction::prepare_file_list: it installs the sent files
// in th's task. On error the buffer is freed.
func (tx *Transaction) prepareFileList(t *kernel.Task) (*translatedFds, error) {
	alloc := tx.takeAllocation()
	if alloc == nil {
		return nil, linuxerr.ESRCH
	}
	files, err := alloc.translateFds(t)
	if err != nil {
		// Free the allocation eagerly.
		alloc.free(nil)
		return nil, err
	}
	tx.mu.Lock()
	tx.allocation = alloc
	tx.mu.Unlock()
	return files, nil
}

// doWork is Transaction::do_work: the receiver reads the transaction.
func (tx *Transaction) doWork(th *Thread, w *returnWriter) (more bool, err error) {
	t := th.task
	// Until the transaction is handed over, a failure sends the sender a failed
	// reply (Rust: the send_failed_reply guard).
	var files *translatedFds
	dismissed := false
	defer func() {
		if dismissed {
			return
		}
		if files != nil {
			files.rollback(t)
		}
		tx.drop()
		if tx.targetNode != nil && !tx.isOneway() {
			tx.from.deliverReply(nil, replyFailed, tx, nil)
		}
	}()

	var terr error
	files, terr = tx.prepareFileList(t)
	if terr != nil {
		// Failure to install the fds: the sender gets a failed reply and the
		// transaction is ignored by the receiver.
		return true, nil
	}

	var tr linux.BinderTransactionData
	if tx.targetNode != nil {
		tr.Target, tr.Cookie = tx.targetNode.getID()
	}
	tr.Code = tx.code
	tr.Flags = tx.flags
	tr.DataSize = tx.dataSize
	tr.DataBuffer = uint64(tx.dataAddress)
	tr.OffsetsSize = tx.offsetsSize
	if tr.OffsetsSize > 0 {
		aligned, _ := ptrAlign(tx.dataSize)
		tr.DataOffsets = uint64(tx.dataAddress) + aligned
	}
	tr.SenderEUID = uint32(tx.senderEuid.In(t.Credentials().UserNamespace).OrOverflow())
	if tx.targetNode != nil && !tx.isOneway() {
		// Not a reply and not one-way.
		tr.SenderPID = int32(t.PIDNamespace().IDOfThreadGroup(tx.from.process.tg))
	}
	code := uint32(linux.BR_TRANSACTION)
	if tx.targetNode == nil {
		code = linux.BR_REPLY
	}

	// Write the transaction code and data to the user buffer.
	if err := w.writeCode(code); err != nil {
		return false, err
	}
	buf := make([]byte, linux.SizeOfBinderTransactionData)
	tr.MarshalBytes(buf)
	if err := w.writePayload(buf); err != nil {
		return false, err
	}

	alloc := tx.takeAllocation()
	if alloc == nil {
		return false, linuxerr.ESRCH
	}

	// From here on no failure path is allowed.
	dismissed = true

	// Commit the files and set the FDs of FDAs to be closed on buffer free.
	alloc.setInfoCloseOnFree(files.commit())

	// It is now userspace's responsibility to free the buffer.
	alloc.keepAlive()

	tx.dropOutstandingTxn()

	// When this is not a reply and not a oneway transaction, update the current
	// transaction. For a reply it was already updated.
	if tx.targetNode != nil && tx.flags&linux.TF_ONE_WAY == 0 {
		th.setCurrentTransaction(tx)
	}
	return false, nil
}

// cancel is Transaction::cancel: the receiver will never read it.
func (tx *Transaction) cancel() {
	if a := tx.takeAllocation(); a != nil {
		a.free(nil)
	}
	// If this is not a reply or oneway transaction, send a dead reply.
	if tx.targetNode != nil && !tx.isOneway() {
		tx.from.deliverReply(nil, replyDead, tx, nil)
	}
	tx.dropOutstandingTxn()
}

func (tx *Transaction) shouldSyncWakeup() bool { return !tx.isOneway() }
