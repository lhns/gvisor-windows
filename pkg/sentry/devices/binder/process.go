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
	"gvisor.dev/gvisor/pkg/sentry/devices/binder/rangealloc"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Ported from Linux drivers/android/binder/process.rs (mainline a79543c1); see
// also struct binder_proc in binder.c (v7.0).
//
// A Process is the binder state of one open file: one per open of a device.
//
// Locks, in this order (the Rust driver's order; a function that takes two
// takes them in this order and never holds two locks of the same kind):
//
//	Context.mu            the context manager (Rust: Context.manager)
//	Process.refsMu        node_refs: the handle table of this process
//	Process.mu            ProcessInner; also guards the nodeInner of every
//	                      Node this process owns (Rust: LockedBy)
//	Thread.mu             InnerThread
//	nodeDeath.mu, Transaction.mu: leaves
//
// Process.mu is only ever held by one process at a time, except through
// nodeRef.update/absorb/clone, which lock the node owner's mu while this
// process's refsMu is held.
type Process struct {
	// ctx is the device the file was opened on. Immutable.
	ctx *Context

	// tg is the thread group that opened the file (the kernel's proc->tsk
	// group leader). Immutable; nil if the open had no task.
	tg *kernel.ThreadGroup

	// k is the kernel, for contexts of work done outside a task. Immutable.
	k *kernel.Kernel

	// pid is the opener's thread group id in the root PID namespace.
	pid int32

	// mmap is the receive buffer (mmap.go).
	mmap mmapState

	// poll is notified (EventIn) whenever work is pushed to the process or one
	// of its threads, or looper_need_return is set (Rust: the PollCondVarBox).
	poll waiter.Queue

	mu sync.Mutex
	// isManager: this process is the context manager.
	isManager bool
	// isDead is set first thing in deferredRelease.
	isDead  bool
	threads map[int32]*Thread
	// readyThreads are the threads waiting for process work, most recent first.
	readyThreads []*Thread
	// nodes are the nodes this process owns, by ptr.
	nodes map[uint64]*Node
	// work is the process work list.
	work workList
	// deliveredDeaths are the death notifications sent and not yet acked.
	deliveredDeaths []*nodeDeath

	requestedThreadCount uint32
	maxThreads           uint32
	startedThreadCount   uint32

	// outstandingTxns counts transactions queued to this process and not yet
	// received (kept for BR_ accounting; freezing is not implemented).
	outstandingTxns uint32

	onewaySpamDetectionEnabled bool

	refsMu sync.Mutex
	// byHandle, byNode and nextHandle are the handle table (ProcessNodeRefs).
	byHandle map[uint32]*nodeRefInfo
	byNode   map[*Node]uint32
	// lowestFree is a lower bound of the lowest unused handle >= 1.
	lowestFree uint32
}

// nodeRefInfo is a handle table entry (NodeRefInfo).
type nodeRefInfo struct {
	debugID uint64
	nodeRef *nodeRef
	death   *nodeDeath
	handle  uint32
}

func newProcess(ctx *Context, k *kernel.Kernel, tg *kernel.ThreadGroup) *Process {
	p := &Process{
		ctx:        ctx,
		tg:         tg,
		k:          k,
		threads:    make(map[int32]*Thread),
		nodes:      make(map[uint64]*Node),
		byHandle:   make(map[uint32]*nodeRefInfo),
		byNode:     make(map[*Node]uint32),
		lowestFree: 1,
	}
	if k != nil && tg != nil {
		p.pid = int32(k.RootPIDNamespace().IDOfThreadGroup(tg))
	}
	return p
}

// flush is Process::flush (the flush file operation, a close(2) of the fd):
// threads waiting in a read return to userspace.
func (p *Process) flush() {
	p.mu.Lock()
	ths := make([]*Thread, 0, len(p.threads))
	for _, th := range p.threads {
		ths = append(ths, th)
	}
	p.mu.Unlock()
	for _, th := range ths {
		th.exitLooper()
	}
}

// release is called when the file is closed (Process::release followed by the
// deferred release the kernel runs on a workqueue; here synchronously).
func (p *Process) release() { p.deferredRelease() }

func (p *Process) notifyPoll() {
	p.poll.Notify(waiter.ReadableEvents)
}

// readiness reports EventIn when work is pending for the process or for any
// thread, or a thread must return to userspace. Rust checks the polling
// thread only; gVisor's Readiness has no caller, so with several polling
// threads this over-reports.
func (p *Process) readiness() waiter.EventMask {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.work.empty() {
		return waiter.ReadableEvents
	}
	for _, th := range p.threads {
		th.mu.Lock()
		r := th.inner.processWorkList || th.inner.looperNeedReturn
		th.mu.Unlock()
		if r {
			return waiter.ReadableEvents
		}
	}
	return 0
}

// pushWorkLocked is ProcessInner::push_work: the work goes to a ready thread,
// else to the process list. Requires p.mu. On error w was not queued.
func (p *Process) pushWorkLocked(w work) error {
	// Try to find a ready thread to which to push the work.
	if len(p.readyThreads) > 0 {
		th := p.readyThreads[0]
		p.readyThreads = p.readyThreads[1:]
		th.inReady = false
		// Push to the thread while holding the process lock. This prevents
		// the thread from giving up (a signal) when we are about to deliver.
		if !th.pushWorkInner(w) {
			return newDead()
		}
		return nil
	}
	if p.isDead {
		return newDead()
	}
	// No thread is waiting for process work: all are busy (one of them will
	// come back and pick it up) or are polling: wake those.
	p.work.pushBack(w)
	p.notifyPoll()
	return nil
}

// pushWork is Process::push_work. On error w was not queued and the caller
// disposes of it.
func (p *Process) pushWork(w work) error {
	p.mu.Lock()
	err := p.pushWorkLocked(w)
	p.mu.Unlock()
	return err
}

func (p *Process) removeNodeLocked(n *Node) {
	if p.nodes[n.ptr] == n {
		delete(p.nodes, n.ptr)
	}
}

// updateNodeRefcountLocked is ProcessInner::update_node_refcount. p must be
// the node's owner. A node that needs delivering goes to thread (deferred) if
// given, else to the process.
func (p *Process) updateNodeRefcountLocked(n *Node, inc, strong bool, count uint64, thread *Thread) {
	if !n.updateRefcountLocked(inc, strong, count) {
		return
	}
	if thread != nil {
		thread.pushWorkDeferred(n)
	} else {
		// May fail if the process is dead: then it does not care.
		_ = p.pushWorkLocked(n)
	}
}

// newNodeRefLocked is ProcessInner::new_node_ref.
func (p *Process) newNodeRefLocked(n *Node, strong bool, thread *Thread) *nodeRef {
	p.updateNodeRefcountLocked(n, true, strong, 1, thread)
	if strong {
		return newNodeRef(n, 1, 0)
	}
	return newNodeRef(n, 0, 1)
}

// newNodeRefWithThreadLocked is ProcessInner::new_node_ref_with_thread: a
// zero-to-one increment is delivered to thread.
func (p *Process) newNodeRefWithThreadLocked(n *Node, strong bool, thread *Thread) *nodeRef {
	if w := n.incrRefcountAllowZero2oneLocked(strong); w != nil {
		thread.pushWorkDeferred(w)
	}
	if strong {
		return newNodeRef(n, 1, 0)
	}
	return newNodeRef(n, 0, 1)
}

// getExistingNodeLocked is ProcessInner::get_existing_node: EINVAL if a node
// with that ptr has another cookie.
func (p *Process) getExistingNodeLocked(ptr, cookie uint64) (*Node, error) {
	n, ok := p.nodes[ptr]
	if !ok {
		return nil, nil
	}
	if n.cookie != cookie {
		return nil, linuxerr.EINVAL
	}
	return n, nil
}

// registerThreadLocked is ProcessInner::register_thread (BC_REGISTER_LOOPER).
func (p *Process) registerThreadLocked() bool {
	if p.requestedThreadCount == 0 {
		return false
	}
	p.requestedThreadCount--
	p.startedThreadCount++
	return true
}

// pullDeliveredDeathLocked is ProcessInner::pull_delivered_death.
func (p *Process) pullDeliveredDeathLocked(cookie uint64) *nodeDeath {
	for i, d := range p.deliveredDeaths {
		if d.cookie == cookie {
			p.deliveredDeaths = append(p.deliveredDeaths[:i:i], p.deliveredDeaths[i+1:]...)
			d.delivered = false
			return d
		}
	}
	return nil
}

// deathDeliveredLocked is ProcessInner::death_delivered.
func (p *Process) deathDeliveredLocked(d *nodeDeath) {
	if d.delivered {
		// Notification added to deliveredDeaths twice.
		return
	}
	d.delivered = true
	p.deliveredDeaths = append(p.deliveredDeaths, d)
}

func (p *Process) removeFromDeliveredDeaths(d *nodeDeath) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !d.delivered {
		return
	}
	for i, x := range p.deliveredDeaths {
		if x == d {
			p.deliveredDeaths = append(p.deliveredDeaths[:i:i], p.deliveredDeaths[i+1:]...)
			break
		}
	}
	d.delivered = false
}

// getWork is Process::get_work.
func (p *Process) getWork() work {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.work.popFront()
}

// getWorkOrRegister is Process::get_work_or_register: it returns work from the
// process list, or registers th as a ready thread (registered == true).
func (p *Process) getWorkOrRegister(th *Thread, threadHasDeferredWork bool) (w work, registered bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if threadHasDeferredWork && !p.work.empty() {
		if w := th.popWorkEvenIfDeferred(); w != nil {
			return w, false
		}
	}
	// Try to get work from the process queue.
	if w := p.work.popFront(); w != nil {
		return w, false
	}
	// Register the thread as ready (Rust: Registration).
	if th.inReady {
		// Same thread registered twice: it should be unreachable.
		return nil, true
	}
	th.inReady = true
	p.readyThreads = append([]*Thread{th}, p.readyThreads...)
	return nil, true
}

// unregisterReady is the Drop of Registration.
func (p *Process) unregisterReady(th *Thread) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !th.inReady {
		return
	}
	for i, x := range p.readyThreads {
		if x == th {
			p.readyThreads = append(p.readyThreads[:i:i], p.readyThreads[i+1:]...)
			break
		}
	}
	th.inReady = false
}

// getCurrentThread is Process::get_current_thread: the Thread of t, created on
// first use. Only the opener's thread group may use the file.
func (p *Process) getCurrentThread(t *kernel.Task) (*Thread, error) {
	if t == nil || t.ThreadGroup() != p.tg {
		return nil, linuxerr.EINVAL
	}
	id := int32(t.Kernel().RootPIDNamespace().IDOfTask(t))
	p.mu.Lock()
	defer p.mu.Unlock()
	if th, ok := p.threads[id]; ok {
		// A tid can be reused by a new task after the old one exited without
		// BINDER_THREAD_EXIT: always use the calling task.
		th.task = t
		return th, nil
	}
	th := newThread(id, p, t)
	p.threads[id] = th
	return th, nil
}

// setAsManager is Process::set_as_manager (BINDER_SET_CONTEXT_MGR[_EXT]).
func (p *Process) setAsManager(t *kernel.Task, info *linux.FlatBinderObject, th *Thread) error {
	var ptr, cookie uint64
	var flags uint32
	if info != nil {
		ptr, cookie, flags = info.Binder, info.Cookie, info.Flags
	}
	ref, err := p.getNode(ptr, cookie, flags, true, th)
	if err != nil {
		return err
	}
	node := ref.node
	if err := p.ctx.setManagerNode(ref, t.Credentials().EffectiveKUID); err != nil {
		ref.release()
		return err
	}
	p.mu.Lock()
	p.isManager = true
	// Force the state of the node to prevent the delivery of
	// BR_ACQUIRE/BR_INCREFS.
	node.forceHasCountLocked()
	p.mu.Unlock()
	return nil
}

// getNode is Process::get_node: a new strong or weak ref to the node (ptr,
// cookie) of this process, which is created if needed. A zero-to-one
// increment is queued on th.
func (p *Process) getNode(ptr, cookie uint64, flags uint32, strong bool, th *Thread) (*nodeRef, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	n, err := p.getExistingNodeLocked(ptr, cookie)
	if err != nil {
		return nil, err
	}
	if n == nil {
		n = newNode(ptr, cookie, flags, p)
		p.nodes[ptr] = n
	}
	return p.newNodeRefWithThreadLocked(n, strong, th), nil
}

// insertOrUpdateHandle is Process::insert_or_update_handle: the handle of ref
// in this process, new or existing. It consumes ref (also on error).
func (p *Process) insertOrUpdateHandle(ref *nodeRef, isManager bool) (uint32, error) {
	p.refsMu.Lock()
	// Do a lookup before inserting.
	if h, ok := p.byNode[ref.node]; ok {
		p.byHandle[h].nodeRef.absorb(ref)
		p.refsMu.Unlock()
		return h, nil
	}
	// ID 0 may only be used by the manager.
	var h uint32
	if _, used := p.byHandle[0]; isManager && !used {
		h = 0
	} else {
		h = p.lowestFree
		if h == 0 {
			h = 1
		}
		for {
			if _, used := p.byHandle[h]; !used {
				break
			}
			h++
		}
		p.lowestFree = h + 1
	}

	// Ensure the process is still alive while we insert a new reference. isDead
	// is set first thing in deferredRelease, so cleanup will not miss the
	// entries inserted below.
	p.mu.Lock()
	dead := p.isDead
	p.mu.Unlock()
	if dead {
		p.refsMu.Unlock()
		ref.release()
		return 0, linuxerr.ESRCH
	}

	p.byNode[ref.node] = h
	p.byHandle[h] = &nodeRefInfo{debugID: nextDebugID(), nodeRef: ref, handle: h}
	p.refsMu.Unlock()
	return h, nil
}

// getTransactionNode is Process::get_transaction_node: the ref a transaction
// to handle goes to.
func (p *Process) getTransactionNode(handle uint32) (*nodeRef, error) {
	// When handle is zero, try to get the context manager.
	if handle == 0 {
		ref, err := p.ctx.getManagerNode(true)
		if err != nil {
			return nil, err
		}
		if ref.node.owner == p {
			ref.release()
			return nil, linuxerr.EINVAL
		}
		return ref, nil
	}
	ref, err := p.getNodeFromHandle(handle, true)
	if err != nil {
		// Transaction to an invalid handle.
		return nil, err
	}
	return ref, nil
}

// getNodeFromHandle is Process::get_node_from_handle.
func (p *Process) getNodeFromHandle(handle uint32, strong bool) (*nodeRef, error) {
	p.refsMu.Lock()
	defer p.refsMu.Unlock()
	info, ok := p.byHandle[handle]
	if !ok {
		return nil, linuxerr.EINVAL
	}
	return info.nodeRef.clone(strong)
}

// updateRef is Process::update_ref: BC_INCREFS/ACQUIRE/RELEASE/DECREFS on a handle.
func (p *Process) updateRef(handle uint32, inc, strong bool) error {
	if inc && handle == 0 {
		if ref, err := p.ctx.getManagerNode(strong); err == nil {
			if ref.node.owner == p {
				ref.release()
				return linuxerr.EINVAL
			}
			_, _ = p.insertOrUpdateHandle(ref, true)
			return nil
		}
	}

	// To preserve the original binder behaviour, only requests where the
	// manager tries to increment references on itself fail.
	var toFree *nodeRef
	p.refsMu.Lock()
	if info, ok := p.byHandle[handle]; ok {
		if info.nodeRef.update(inc, strong) {
			// Clean up the death notification attached to this ref.
			if info.death != nil {
				info.death.setCleared(true)
				p.removeFromDeliveredDeaths(info.death)
			}
			// Remove the ref from the process tables.
			delete(p.byHandle, handle)
			delete(p.byNode, info.nodeRef.node)
			if handle < p.lowestFree {
				p.lowestFree = handle
			}
			toFree = info.nodeRef
		}
	}
	// else: no such ref (expected for refs cleared at process exit).
	p.refsMu.Unlock()
	toFree.release()
	return nil
}

// updateNode is Process::update_node: a BINDER object in a freed buffer gives
// its user ref on the node back.
func (p *Process) updateNode(ptr, cookie uint64, strong bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if n, err := p.getExistingNodeLocked(ptr, cookie); err == nil && n != nil {
		p.updateNodeRefcountLocked(n, false, strong, 1, nil)
	}
}

// incRefDone is Process::inc_ref_done (BC_INCREFS_DONE/BC_ACQUIRE_DONE).
func (p *Process) incRefDone(r *userReader, strong bool) error {
	ptr, err := r.readU64()
	if err != nil {
		return err
	}
	cookie, err := r.readU64()
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if n, err := p.getExistingNodeLocked(ptr, cookie); err == nil && n != nil {
		if n.incRefDoneLocked(strong) {
			// Only fails if the process is dead.
			_ = p.pushWorkLocked(n)
		}
	}
	return nil
}

// bufferAlloc is Process::buffer_alloc: a buffer of size bytes in this
// process's receive mapping, its pages in use. On error nothing is held.
func (p *Process) bufferAlloc(debugID uint64, size uint64, info *transactionInfo) (*allocation, error) {
	pages := p.mmap.pages()
	p.mu.Lock()
	a := p.mmap.allocator()
	if a == nil || pages == nil {
		p.mu.Unlock()
		return nil, newDead()
	}
	res, err := a.ReserveNew(rangealloc.ReserveArgs{
		Size:     size,
		IsOneway: info.isOneway(),
		DebugID:  debugID,
		PID:      info.fromPID,
	})
	p.mu.Unlock()
	if err != nil {
		return nil, rangeAllocErrno(err)
	}
	info.onewaySpamSuspect = res.OnewaySpamDetected
	alloc := newAllocation(p, debugID, res.Offset, size, pages.userAddr(res.Offset))

	// This allocation is marked in use until the allocation frees it. It is
	// not called with a lock held: pages may be allocated.
	const pageSize = hostarch.PageSize
	if err := pages.useRange(int(res.Offset/pageSize), int((res.Offset+size+pageSize-1)/pageSize)); err != nil {
		alloc.free(nil)
		return nil, err
	}
	return alloc, nil
}

func rangeAllocErrno(err error) error {
	switch err {
	case rangealloc.ErrNoSpace:
		return linuxerr.ENOSPC
	case rangealloc.ErrNotFound:
		return linuxerr.ENOENT
	case rangealloc.ErrPermission:
		return linuxerr.EPERM
	}
	return linuxerr.EINVAL
}

// bufferGet is Process::buffer_get: the buffer at the guest address ptr, taken
// for freeing, or nil.
func (p *Process) bufferGet(ptr uint64) *allocation {
	pages := p.mmap.pages()
	if pages == nil {
		return nil
	}
	base := uint64(pages.userAddr(0))
	if ptr < base {
		return nil
	}
	off := ptr - base
	p.mu.Lock()
	a := p.mmap.allocator()
	if a == nil {
		p.mu.Unlock()
		return nil
	}
	size, debugID, data, err := a.ReserveExisting(off)
	p.mu.Unlock()
	if err != nil {
		return nil
	}
	alloc := newAllocation(p, debugID, off, size, hostarch.Addr(ptr))
	alloc.info = data
	return alloc
}

// bufferRawFree is Process::buffer_raw_free: the buffer at the guest address
// ptr goes back to the allocator.
func (p *Process) bufferRawFree(ptr hostarch.Addr) {
	pages := p.mmap.pages()
	if pages == nil {
		return
	}
	base := pages.userAddr(0)
	if ptr < base {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	a := p.mmap.allocator()
	if a == nil {
		return
	}
	freed, err := a.ReservationAbort(uint64(ptr - base))
	if err != nil {
		// Pointer failed to free.
		return
	}
	// No more allocations in this range. Done before the lock is released so
	// that useRange is not used on these pages until stopUsingRange returns.
	if freed.StartPage < freed.EndPage {
		pages.stopUsingRange(int(freed.StartPage), int(freed.EndPage))
	}
}

// bufferMakeFreeable is Process::buffer_make_freeable: the buffer is handed to
// userspace, which frees it with BC_FREE_BUFFER.
func (p *Process) bufferMakeFreeable(offset uint64, info *allocationInfo) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if a := p.mmap.allocator(); a != nil {
		_ = a.ReservationCommit(offset, info)
	}
}

// registerThread is Process::register_thread.
func (p *Process) registerThread() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.registerThreadLocked()
}

// removeThread is Process::remove_thread (BINDER_THREAD_EXIT).
func (p *Process) removeThread(th *Thread) {
	p.mu.Lock()
	delete(p.threads, th.id)
	p.mu.Unlock()
	th.release()
}

// needsThread is Process::needs_thread: BR_SPAWN_LOOPER is due.
func (p *Process) needsThread() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	ret := p.requestedThreadCount == 0 && len(p.readyThreads) == 0 && p.startedThreadCount < p.maxThreads
	if ret {
		p.requestedThreadCount++
	}
	return ret
}

// requestDeath is Process::request_death (BC_REQUEST_DEATH_NOTIFICATION).
func (p *Process) requestDeath(r *userReader) error {
	handle, err := r.readU32()
	if err != nil {
		return err
	}
	cookie, err := r.readU64()
	if err != nil {
		return err
	}
	p.refsMu.Lock()
	defer p.refsMu.Unlock()
	info, ok := p.byHandle[handle]
	if !ok {
		// Invalid ref.
		return nil
	}
	if info.death != nil {
		// A request is already set for this handle.
		return nil
	}
	death := newNodeDeath(info.nodeRef.node, p, cookie)

	// Register the death notification.
	owner := info.nodeRef.node.owner
	owner.mu.Lock()
	info.death = death
	if owner.isDead {
		owner.mu.Unlock()
		death.setDead()
	} else {
		info.nodeRef.node.addDeathLocked(death)
		owner.mu.Unlock()
	}
	return nil
}

// clearDeath is Process::clear_death (BC_CLEAR_DEATH_NOTIFICATION).
func (p *Process) clearDeath(r *userReader, th *Thread) error {
	handle, err := r.readU32()
	if err != nil {
		return err
	}
	cookie, err := r.readU64()
	if err != nil {
		return err
	}
	p.refsMu.Lock()
	info, ok := p.byHandle[handle]
	if !ok {
		// Invalid ref.
		p.refsMu.Unlock()
		return nil
	}
	death := info.death
	if death == nil {
		// No death notification is active.
		p.refsMu.Unlock()
		return nil
	}
	if death.cookie != cookie {
		p.refsMu.Unlock()
		return nil
	}
	info.death = nil
	// Update state and determine if a work item must be queued: only if the
	// node is not dead or userspace already completed the notification.
	shouldSchedule := death.setCleared(false)
	p.refsMu.Unlock()

	if shouldSchedule && death.tryQueue() {
		_ = th.pushWorkIfLooper(death)
	}
	return nil
}

// deadBinderDone is Process::dead_binder_done (BC_DEAD_BINDER_DONE).
func (p *Process) deadBinderDone(cookie uint64, th *Thread) {
	p.mu.Lock()
	d := p.pullDeliveredDeathLocked(cookie)
	p.mu.Unlock()
	if d != nil {
		d.setNotificationDone(th)
	}
}

func (p *Process) isOnewaySpamDetectionEnabled() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.onewaySpamDetectionEnabled
}

// addOutstandingTxnLocked and dropOutstandingTxn count the transactions
// queued to the process and not yet received.
func (p *Process) addOutstandingTxnLocked() { p.outstandingTxns++ }

func (p *Process) dropOutstandingTxn() {
	p.mu.Lock()
	if p.outstandingTxns > 0 {
		p.outstandingTxns--
	}
	p.mu.Unlock()
}

// getNodeDebugInfo is Process::get_node_debug_info: the first node with a ptr
// above the given one.
func (p *Process) getNodeDebugInfo(in linux.BinderNodeDebugInfo) linux.BinderNodeDebugInfo {
	var out linux.BinderNodeDebugInfo
	if in.Ptr == ^uint64(0) {
		return out
	}
	start := in.Ptr + 1
	p.mu.Lock()
	defer p.mu.Unlock()
	var best *Node
	for ptr, n := range p.nodes {
		if ptr >= start && (best == nil || ptr < best.ptr) {
			best = n
		}
	}
	if best != nil {
		best.populateDebugInfoLocked(&out)
	}
	return out
}

// getNodeInfoFromRef is Process::get_node_info_from_ref.
func (p *Process) getNodeInfoFromRef(out *linux.BinderNodeInfoForRef) error {
	if out.StrongCount != 0 || out.WeakCount != 0 || out.Reserved1 != 0 || out.Reserved2 != 0 || out.Reserved3 != 0 {
		return linuxerr.EINVAL
	}
	// Only the context manager may use this ioctl.
	p.mu.Lock()
	isManager := p.isManager
	p.mu.Unlock()
	if !isManager {
		return linuxerr.EPERM
	}
	p.refsMu.Lock()
	defer p.refsMu.Unlock()
	info, ok := p.byHandle[out.Handle]
	if !ok {
		return linuxerr.EINVAL
	}
	if s, _ := info.nodeRef.getCount(); s == 0 {
		// A weak ref used as a strong ref.
		return linuxerr.EINVAL
	}
	o := info.nodeRef.node.owner
	o.mu.Lock()
	info.nodeRef.node.populateCountsLocked(out)
	o.mu.Unlock()
	return nil
}

// deferredRelease is Process::deferred_release: the file was closed.
func (p *Process) deferredRelease() {
	p.mu.Lock()
	p.isDead = true
	isManager := p.isManager
	p.mu.Unlock()

	if isManager {
		p.ctx.unsetManagerNode()
	}

	// Release threads.
	p.mu.Lock()
	threads := p.threads
	p.threads = make(map[int32]*Thread)
	for _, th := range p.readyThreads {
		th.inReady = false
	}
	p.readyThreads = nil
	p.mu.Unlock()
	for _, th := range threads {
		th.release()
	}

	// Release nodes.
	for {
		p.mu.Lock()
		var n *Node
		for ptr, x := range p.nodes {
			n = x
			delete(p.nodes, ptr)
			break
		}
		p.mu.Unlock()
		if n == nil {
			break
		}
		n.release()
	}

	// Clear death notifications from the nodes (that belong to other
	// processes) and release the refs on foreign nodes.
	p.refsMu.Lock()
	byHandle := p.byHandle
	p.byHandle = make(map[uint32]*nodeRefInfo)
	p.byNode = make(map[*Node]uint32)
	p.refsMu.Unlock()
	for _, info := range byHandle {
		if info.death != nil {
			info.death.setCleared(false)
		}
	}
	for _, info := range byHandle {
		info.nodeRef.release()
	}

	// Cancel all pending work items.
	for {
		w := p.getWork()
		if w == nil {
			break
		}
		w.cancel()
	}

	// Clear the delivered deaths list.
	p.mu.Lock()
	for _, d := range p.deliveredDeaths {
		d.delivered = false
	}
	p.deliveredDeaths = nil
	p.mu.Unlock()

	// Free any resources kept alive by allocated buffers, before the pages go.
	if a := p.mmap.takeAllocator(); a != nil {
		a.TakeForEach(func(offset, size, debugID uint64, data *allocationInfo) {
			alloc := newAllocation(p, debugID, offset, size, p.mmap.pages().userAddr(offset))
			alloc.info = data
			alloc.free(nil)
		})
	}
	p.mmap.release()
}
