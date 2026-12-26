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
	"gvisor.dev/gvisor/pkg/sync"
)

// Ported from Linux drivers/android/binder/thread.rs (mainline a79543c1); see
// also binder_thread in binder.c (v7.0).
//
// A Thread is one userspace thread that uses a Process. Lock order, shared
// with the other files: Context.mu, Process.refsMu, Process.mu (of the node's
// owner or of the process being pushed to), Thread.mu, nodeDeath.mu,
// transaction.mu. Nothing that blocks (guest memory copies, page allocation,
// fd installs, Task.Block) runs under Process.mu or Thread.mu except where
// noted: Rust holds those only briefly too.

// Looper state flags (LooperFlag).
const (
	looperRegistered = 1 << iota
	looperEntered
	looperExited
	looperInvalid
	looperWaiting
	looperWaitingProc
	looperPoll
)

// innerThread is InnerThread, guarded by Thread.mu.
type innerThread struct {
	looperFlags uint32
	// looperNeedReturn makes a waiting read return to userspace.
	looperNeedReturn bool
	isDead           bool
	// replyWork and returnWork are reusable error work items: replyWork is
	// delivered to this thread when its outgoing transaction fails or its
	// target dies, returnWork carries errors of its own commands.
	replyWork, returnWork *threadError
	// processWorkList: the thread may take work from the process queue even
	// though its own list is not empty (work_list entries pushed with
	// pushWorkDeferred are not delivered before the thread has to wait).
	processWorkList bool
	workList        workList
	// currentTransaction is the top of the thread's transaction stack.
	currentTransaction *Transaction
	extendedError      linux.BinderExtendedError
}

func (in *innerThread) popWork() work {
	if !in.processWorkList {
		return nil
	}
	w := in.workList.popFront()
	in.processWorkList = !in.workList.empty()
	return w
}

// pushWork queues w; it reports false if the thread is dead (w was not queued).
func (in *innerThread) pushWork(w work) bool {
	if in.isDead {
		return false
	}
	in.workList.pushBack(w)
	in.processWorkList = true
	return true
}

func (in *innerThread) pushErrorWork(te *threadError, code uint32) {
	if te.queued.Load() {
		// The work is already in use (Rust: "already in use" warning).
		return
	}
	te.queued.Store(true)
	te.errorCode.Store(code)
	in.pushWork(te)
}

func (in *innerThread) pushReplyWork(code uint32)  { in.pushErrorWork(in.replyWork, code) }
func (in *innerThread) pushReturnWork(code uint32) { in.pushErrorWork(in.returnWork, code) }

func (in *innerThread) pushWorkDeferred(w work) { in.workList.pushBack(w) }

// popTransactionToReply is InnerThread::pop_transaction_to_reply.
func (in *innerThread) popTransactionToReply(th *Thread) (*Transaction, error) {
	tx := in.currentTransaction
	if tx == nil {
		return nil, linuxerr.EINVAL
	}
	if tx.from == th {
		return nil, linuxerr.EINVAL
	}
	// Find a new current transaction for this thread.
	in.currentTransaction = tx.findFrom(th)
	return tx, nil
}

// popTransactionReplied is InnerThread::pop_transaction_replied.
func (in *innerThread) popTransactionReplied(tx *Transaction) bool {
	if in.currentTransaction == nil || in.currentTransaction != tx {
		return false
	}
	in.currentTransaction = tx.fromParent
	return true
}

func (in *innerThread) looperEnter() {
	in.looperFlags |= looperEntered
	if in.looperFlags&looperRegistered != 0 {
		in.looperFlags |= looperInvalid
	}
}

func (in *innerThread) looperRegister(valid bool) {
	in.looperFlags |= looperRegistered
	if !valid || in.looperFlags&looperEntered != 0 {
		in.looperFlags |= looperInvalid
	}
}

func (in *innerThread) looperExit() { in.looperFlags |= looperExited }

func (in *innerThread) isLooper() bool {
	return in.looperFlags&(looperEntered|looperRegistered) != 0
}

func (in *innerThread) shouldUseProcessWorkQueue() bool {
	return in.currentTransaction == nil && !in.processWorkList && in.isLooper()
}

// Thread is a userspace thread using a Process.
type Thread struct {
	// id is the thread's tid in the root PID namespace.
	id      int32
	process *Process
	// task is the task that first used the process; ids are never reused while
	// the task lives, so it is the task of every later call by this thread.
	task *kernel.Task

	mu    sync.Mutex
	inner innerThread

	// wake replaces work_condvar: a push puts a token, a waiting read takes it.
	wake chan struct{}

	// inReady: on process.readyThreads, guarded by process.mu.
	inReady bool
}

func newThread(id int32, p *Process, t *kernel.Task) *Thread {
	th := &Thread{id: id, process: p, task: t, wake: make(chan struct{}, 1)}
	th.inner.replyWork = newThreadError()
	th.inner.returnWork = newThreadError()
	// The C driver starts with id 0 (Rust numbers the first errors).
	th.inner.extendedError = linux.BinderExtendedError{Command: linux.BR_OK}
	return th
}

func (th *Thread) notify() {
	select {
	case th.wake <- struct{}{}:
	default:
	}
}

// clearExtendedError starts a command's extended error.
func (th *Thread) clearExtendedError(debugID uint64) {
	th.mu.Lock()
	th.inner.extendedError = linux.BinderExtendedError{ID: uint32(debugID), Command: linux.BR_OK}
	th.mu.Unlock()
}

// getExtendedError is Thread::get_extended_error: it returns and resets it.
func (th *Thread) getExtendedError() linux.BinderExtendedError {
	th.mu.Lock()
	defer th.mu.Unlock()
	ee := th.inner.extendedError
	th.inner.extendedError = linux.BinderExtendedError{Command: linux.BR_OK}
	return ee
}

func (th *Thread) setCurrentTransaction(tx *Transaction) {
	th.mu.Lock()
	th.inner.currentTransaction = tx
	th.mu.Unlock()
}

func (th *Thread) hasCurrentTransaction() bool {
	th.mu.Lock()
	defer th.mu.Unlock()
	return th.inner.currentTransaction != nil
}

// getWorkLocal is Thread::get_work_local: it waits only on the thread's own
// list (used while the thread is in a transaction).
func (th *Thread) getWorkLocal(t *kernel.Task, wait bool) (work, error) {
	th.mu.Lock()
	if th.inner.looperNeedReturn {
		w := th.inner.popWork()
		th.mu.Unlock()
		return w, nil
	}
	// Try once if the caller does not want to wait.
	if !wait {
		w := th.inner.popWork()
		th.mu.Unlock()
		if w == nil {
			return nil, linuxerr.EAGAIN
		}
		return w, nil
	}
	// Loop waiting only on the local queue.
	for {
		if w := th.inner.popWork(); w != nil {
			th.mu.Unlock()
			return w, nil
		}
		th.inner.looperFlags |= looperWaiting
		th.mu.Unlock()
		err := t.Block(th.wake)
		th.mu.Lock()
		th.inner.looperFlags &^= looperWaiting
		if err != nil {
			th.mu.Unlock()
			return nil, linuxerr.EINTR
		}
		if th.inner.looperNeedReturn {
			th.mu.Unlock()
			return nil, nil
		}
	}
}

// getWork is Thread::get_work: it takes work from the thread's list, then the
// process's, and waits registered as a ready thread.
func (th *Thread) getWork(t *kernel.Task, wait bool) (work, error) {
	th.mu.Lock()
	// process_work_list makes us go to sleep even if there is work in the
	// thread's list, but it does not apply to the process list, and the
	// thread's list is still delivered first: so in some cases the thread work
	// must be returned now even if we were asked to wait.
	if th.inner.looperNeedReturn {
		th.inner.processWorkList = true
	}
	if !wait {
		th.inner.processWorkList = true
	}
	if w := th.inner.popWork(); w != nil {
		th.mu.Unlock()
		return w, nil
	}
	if th.inner.looperNeedReturn {
		th.mu.Unlock()
		return th.process.getWork(), nil
	}
	// If the thread list is empty, popWork has set processWorkList back to false.
	threadHasDeferredWork := !th.inner.workList.empty()
	th.mu.Unlock()

	// If the caller doesn't want to wait, try to grab work from the process
	// queue: nothing is queued directly to the thread, since it is not in a
	// transaction and not in the ready list.
	if !wait {
		if w := th.process.getWork(); w != nil {
			return w, nil
		}
		return nil, linuxerr.EAGAIN
	}

	// Get work from the process queue. If none is available, atomically
	// register as ready.
	w, registered := th.process.getWorkOrRegister(th, threadHasDeferredWork)
	if !registered {
		return w, nil
	}

	th.mu.Lock()
	for {
		if w := th.inner.popWork(); w != nil {
			th.mu.Unlock()
			th.process.unregisterReady(th)
			return w, nil
		}
		th.inner.looperFlags |= looperWaiting | looperWaitingProc
		th.mu.Unlock()
		err := t.Block(th.wake)
		th.mu.Lock()
		th.inner.looperFlags &^= looperWaiting | looperWaitingProc

		if err != nil || th.inner.looperNeedReturn {
			// Pull the thread off the ready list, then check the state again
			// once it is off the list, so that nothing queued in the meantime
			// is lost: if something was queued, return it instead of the error.
			th.mu.Unlock()
			th.process.unregisterReady(th)
			th.mu.Lock()
			th.inner.processWorkList = true
			w := th.inner.popWork()
			th.mu.Unlock()
			if w != nil {
				return w, nil
			}
			if err != nil {
				return nil, linuxerr.EINTR
			}
			return nil, nil
		}
	}
}

// pushWork queues w to the thread and wakes it. It reports false if the thread
// is dead (w was not queued).
func (th *Thread) pushWork(w work) bool {
	return th.pushWorkInner(w)
}

func (th *Thread) pushWorkInner(w work) bool {
	th.mu.Lock()
	ok := th.inner.pushWork(w)
	th.mu.Unlock()
	if ok {
		th.notify()
		th.process.notifyPoll()
	}
	return ok
}

// pushWorkIfLooper is Thread::push_work_if_looper: to this thread if it is a
// looper, else to the process.
func (th *Thread) pushWorkIfLooper(w work) error {
	th.mu.Lock()
	if th.inner.isLooper() && !th.inner.isDead {
		// Not waking the thread: this is a reply to the current thread.
		th.inner.pushWork(w)
		th.mu.Unlock()
		th.process.notifyPoll()
		return nil
	}
	th.mu.Unlock()
	return th.process.pushWork(w)
}

func (th *Thread) pushWorkDeferred(w work) {
	th.mu.Lock()
	th.inner.pushWorkDeferred(w)
	th.mu.Unlock()
}

func (th *Thread) pushReturnWork(code uint32) {
	th.mu.Lock()
	th.inner.pushReturnWork(code)
	th.mu.Unlock()
	th.process.notifyPoll()
}

func (th *Thread) popWorkEvenIfDeferred() work {
	th.mu.Lock()
	defer th.mu.Unlock()
	th.inner.processWorkList = true
	return th.inner.popWork()
}

// unwindTransactionStack is Thread::unwind_transaction_stack: every
// transaction this thread was serving gets a dead reply.
func (th *Thread) unwindTransactionStack() {
	cur := th
	for {
		cur.mu.Lock()
		tx, err := cur.inner.popTransactionToReply(cur)
		cur.mu.Unlock()
		if err != nil {
			return
		}
		if !tx.from.deliverSingleReply(nil, replyDead, tx, nil) {
			return
		}
		cur = tx.from
	}
}

// replyCode is the Err(u32) of a reply: a BR_ code instead of a transaction.
type replyCode uint32

var (
	replyFailed = replyCode(linux.BR_FAILED_REPLY)
	replyDead   = replyCode(linux.BR_DEAD_REPLY)
)

// deliverReply is Thread::deliver_reply: tx's sender (this thread) gets the
// reply (a transaction) or a BR_ code.
func (th *Thread) deliverReply(reply *Transaction, code replyCode, tx *Transaction, ee *linux.BinderExtendedError) {
	if th.deliverSingleReply(reply, code, tx, ee) {
		tx.from.unwindTransactionStack()
	}
}

// deliverSingleReply reports whether the thread is dead and the unwinding must
// go on.
func (th *Thread) deliverSingleReply(reply *Transaction, code replyCode, tx *Transaction, ee *linux.BinderExtendedError) bool {
	if reply != nil {
		reply.setOutstanding(th.process)
	}
	th.mu.Lock()
	if !th.inner.popTransactionReplied(tx) {
		th.mu.Unlock()
		// The reply goes nowhere: Rust drops it.
		if reply != nil {
			reply.drop()
		}
		return false
	}
	if th.inner.isDead {
		th.mu.Unlock()
		if reply != nil {
			reply.drop()
		}
		return true
	}
	if ee != nil && th.inner.extendedError.Command == linux.BR_OK {
		th.inner.extendedError = *ee
	}
	if reply != nil {
		th.inner.pushWork(reply)
	} else {
		th.inner.pushReplyWork(uint32(code))
	}
	th.mu.Unlock()
	th.notify()
	th.process.notifyPoll()
	return false
}

func (th *Thread) isCurrentTransaction(tx *Transaction) bool {
	th.mu.Lock()
	defer th.mu.Unlock()
	return th.inner.currentTransaction != nil && th.inner.currentTransaction == tx
}

func (th *Thread) topOfTransactionStack() (*Transaction, error) {
	th.mu.Lock()
	defer th.mu.Unlock()
	if cur := th.inner.currentTransaction; cur != nil {
		if cur.from == th {
			// Got a new transaction with a bad transaction stack.
			return nil, linuxerr.EINVAL
		}
		return cur, nil
	}
	return nil, nil
}

// exitLooper is Thread::exit_looper (the flush of a close(2): not wired up, the
// Sentry has no per-close hook).
func (th *Thread) exitLooper() {
	th.mu.Lock()
	notify := th.inner.looperFlags&looperWaiting != 0
	if notify {
		th.inner.looperNeedReturn = true
	}
	th.mu.Unlock()
	if notify {
		th.notify()
	}
}

// release is Thread::release: the thread exits (BINDER_THREAD_EXIT or process
// release).
func (th *Thread) release() {
	th.mu.Lock()
	th.inner.isDead = true
	th.mu.Unlock()

	th.unwindTransactionStack()

	// Cancel all pending work items.
	for {
		w := th.popWorkEvenIfDeferred()
		if w == nil {
			return
		}
		w.cancel()
	}
}

// threadError is ThreadError: a BR_ error code queued on the thread.
type threadError struct {
	errorCode atomic.Uint32
	// queued: on a thread work list.
	queued atomic.Bool
}

func newThreadError() *threadError {
	e := &threadError{}
	e.errorCode.Store(linux.BR_OK)
	return e
}

func (e *threadError) isUnused() bool { return e.errorCode.Load() == linux.BR_OK }

func (e *threadError) doWork(_ *Thread, w *returnWriter) (bool, error) {
	code := e.errorCode.Load()
	e.errorCode.Store(linux.BR_OK)
	e.queued.Store(false)
	if err := w.writeCode(code); err != nil {
		return false, err
	}
	return true, nil
}

func (e *threadError) cancel()                { e.queued.Store(false) }
func (e *threadError) shouldSyncWakeup() bool { return false }

var _ = hostarch.PageSize
