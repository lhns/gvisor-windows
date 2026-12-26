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
	"gvisor.dev/gvisor/pkg/sync"
)

// Ported from Linux drivers/android/binder/node.rs and node/wrapper.rs
// (mainline a79543c1); see also binder_node in binder.c (v7.0).
//
// Every field of nodeInner is guarded by the owner's Process.mu (Rust's
// LockedBy<NodeInner, ProcessInner>); methods named ...Locked need it held.

// deliveryState keeps track of how a node is scheduled: the node itself or a
// critIncrWrapper can be on a work list, never the node twice (Rust gets that
// from ListArc; here this state is the only tracker).
//
// A strong zero-to-one increment whose node is already queued for something
// else is delivered through a wrapper, because the increment must reach the
// thread that made it. The wrapper "moves" the node: when the node's own
// entry is delivered while the wrapper is pending, it does nothing.
type deliveryState struct {
	// hasPushedNode: the Node is on a work list.
	hasPushedNode bool
	// hasPushedWrapper: a critIncrWrapper is on a work list (strong zero2one only).
	hasPushedWrapper bool
	// hasWeakZero2one: the queued Node is there for a weak zero-to-one increment.
	hasWeakZero2one bool
	// hasStrongZero2one: the queued wrapper or Node is there for a strong
	// zero-to-one increment.
	hasStrongZero2one bool
}

func (d *deliveryState) shouldNormalPush() bool {
	return !d.hasPushedNode && !d.hasPushedWrapper
}

func (d *deliveryState) didNormalPush() { d.hasPushedNode = true }

func (d *deliveryState) shouldPushWeakZero2one() bool {
	return !d.hasWeakZero2one && !d.hasStrongZero2one
}

func (d *deliveryState) canPushWeakZero2oneNormally() bool { return !d.hasPushedNode }

func (d *deliveryState) didPushWeakZero2one() {
	d.hasPushedNode = true
	d.hasWeakZero2one = true
}

func (d *deliveryState) shouldPushStrongZero2one() bool { return !d.hasStrongZero2one }

func (d *deliveryState) canPushStrongZero2oneNormally() bool { return !d.hasPushedNode }

func (d *deliveryState) didPushStrongZero2one() {
	d.hasPushedNode = true
	d.hasStrongZero2one = true
}

func (d *deliveryState) didPushStrongZero2oneWrapper() {
	d.hasPushedWrapper = true
	d.hasStrongZero2one = true
}

// nodeDone: the Node was delivered or dropped, and no wrapper is scheduled.
func (d *deliveryState) nodeDone() {
	d.hasPushedNode = false
	d.hasWeakZero2one = false
	d.hasStrongZero2one = false
}

// countState is a node refcount held by NodeRefs.
type countState struct {
	count uint64
	// hasCount: the owning process thinks we hold a refcount (even if count is
	// above one, it is incremented once there).
	hasCount bool
}

type nodeInner struct {
	strong, weak countState
	delivery     deliveryState
	// onewayTodo holds oneway transactions waiting for the previous one to be
	// freed: oneways to one node are serialized.
	onewayTodo []*Transaction
	// hasOnewayTransaction: a oneway transaction is out; later ones queue.
	hasOnewayTransaction bool
	// deathList: notifications to deliver when the node dies.
	deathList []*nodeDeath
	// activeIncRefs counts BR_INCREFS/BR_ACQUIRE not yet acked; while nonzero
	// BR_RELEASE/BR_DECREFS wait, so userspace sees them in order.
	activeIncRefs uint8
	// isDeleted: doWorkLocked removed the node from the owner's nodes.
	isDeleted bool
}

// Node is a binder object owned by a process.
type Node struct {
	debugID uint64
	ptr     uint64
	cookie  uint64
	flags   uint32
	owner   *Process
	inner   nodeInner // guarded by owner.mu
}

func newNode(ptr, cookie uint64, flags uint32, owner *Process) *Node {
	return &Node{debugID: nextDebugID(), ptr: ptr, cookie: cookie, flags: flags, owner: owner}
}

// critIncrWrapper is the second way to schedule a node (node/wrapper.rs).
type critIncrWrapper struct {
	node *Node
}

// getID is Node::get_id.
func (n *Node) getID() (ptr, cookie uint64) { return n.ptr, n.cookie }

// addDeath is Node::add_death. Requires owner.mu.
func (n *Node) addDeathLocked(d *nodeDeath) {
	n.inner.deathList = append(n.inner.deathList, d)
}

func (n *Node) removeDeathLocked(d *nodeDeath) {
	l := n.inner.deathList
	for i, x := range l {
		if x == d {
			n.inner.deathList = append(l[:i:i], l[i+1:]...)
			return
		}
	}
}

// incRefDoneLocked is Node::inc_ref_done_locked: reports whether the caller
// must queue the node (a decrement postponed by the active increment is due).
func (n *Node) incRefDoneLocked(strong bool) (push bool) {
	inner := &n.inner
	if inner.activeIncRefs == 0 {
		return false
	}
	inner.activeIncRefs--
	if inner.activeIncRefs != 0 {
		return false
	}
	// Having active inc_refs can inhibit dropping of ref-counts. Calculate
	// whether we would send a refcount decrement, and if so, schedule us.
	s := inner.strong.count > 0
	hasStrong := inner.strong.hasCount
	w := s || inner.weak.count > 0
	hasWeak := inner.weak.hasCount
	shouldDropWeak := !w && hasWeak
	shouldDropStrong := !s && hasStrong
	if (shouldDropWeak || shouldDropStrong) && inner.delivery.shouldNormalPush() {
		inner.delivery.didNormalPush()
		return true
	}
	return false
}

// updateRefcountLocked is Node::update_refcount_locked: it returns true if
// the caller must queue the node. Not for zero-to-one increments.
func (n *Node) updateRefcountLocked(inc, strong bool, count uint64) (push bool) {
	isDead := n.owner.isDead
	inner := &n.inner
	state := &inner.weak
	if strong {
		state = &inner.strong
	}
	var needPush bool
	if inc {
		state.count += count
		needPush = !isDead && !state.hasCount
	} else {
		if state.count < count {
			// Refcount underflow: ignore, as Rust.
			return false
		}
		state.count -= count
		needPush = !isDead && state.count == 0 && state.hasCount
	}
	if needPush && inner.delivery.shouldNormalPush() {
		inner.delivery.didNormalPush()
		return true
	}
	return false
}

// incrRefcountAllowZero2oneLocked is Node::incr_refcount_allow_zero2one_with_wrapper:
// it increments and returns the work to queue on the incrementing thread, if any.
func (n *Node) incrRefcountAllowZero2oneLocked(strong bool) work {
	isDead := n.owner.isDead
	inner := &n.inner
	state := &inner.weak
	if strong {
		state = &inner.strong
	}
	state.count++
	if isDead || state.hasCount {
		return nil
	}
	// Userspace needs to be notified of this.
	switch {
	case !strong && inner.delivery.shouldPushWeakZero2one():
		inner.delivery.didPushWeakZero2one()
		return n
	case strong && inner.delivery.shouldPushStrongZero2one():
		if inner.delivery.canPushStrongZero2oneNormally() {
			inner.delivery.didPushStrongZero2one()
			return n
		}
		// The node is queued for something else: use a wrapper (Rust's
		// CouldNotDeliverCriticalIncrement and the retry with a wrapper).
		inner.delivery.didPushStrongZero2oneWrapper()
		return &critIncrWrapper{node: n}
	}
	// Work is already pushed, and we don't need to push again.
	return nil
}

// updateRefcount is Node::update_refcount.
func (n *Node) updateRefcount(inc bool, count uint64, strong bool) {
	o := n.owner
	o.mu.Lock()
	defer o.mu.Unlock()
	o.updateNodeRefcountLocked(n, inc, strong, count, nil)
}

// populateCounts is Node::populate_counts. Requires owner.mu.
func (n *Node) populateCountsLocked(out *linux.BinderNodeInfoForRef) {
	out.StrongCount = clampU32(n.inner.strong.count)
	out.WeakCount = clampU32(n.inner.weak.count)
}

// populateDebugInfo is Node::populate_debug_info. Requires owner.mu.
func (n *Node) populateDebugInfoLocked(out *linux.BinderNodeDebugInfo) {
	out.Ptr = n.ptr
	out.Cookie = n.cookie
	if n.inner.strong.hasCount {
		out.HasStrongRef = 1
	}
	if n.inner.weak.hasCount {
		out.HasWeakRef = 1
	}
}

func clampU32(v uint64) uint32 {
	if v > 0xffffffff {
		return 0xffffffff
	}
	return uint32(v)
}

// forceHasCount is Node::force_has_count: the context manager's node never
// sends BR_INCREFS/BR_ACQUIRE. Requires owner.mu.
func (n *Node) forceHasCountLocked() {
	n.inner.strong.hasCount = true
	n.inner.weak.hasCount = true
}

func (n *Node) write(w *returnWriter, code uint32) error {
	if err := w.writeCode(code); err != nil {
		return err
	}
	return w.writePayload(le64(n.ptr, n.cookie))
}

// submitOnewayLocked is Node::submit_oneway. Requires owner.mu. On error the
// transaction was not queued.
func (n *Node) submitOnewayLocked(t *Transaction) error {
	o := n.owner
	if o.isDead {
		return newDead()
	}
	if n.inner.hasOnewayTransaction {
		n.inner.onewayTodo = append(n.inner.onewayTodo, t)
		return nil
	}
	n.inner.hasOnewayTransaction = true
	if err := o.pushWorkLocked(t); err != nil {
		return err
	}
	return nil
}

// release is Node::release: the owner is dying; cancel the queued oneways and
// tell the death listeners.
func (n *Node) release() {
	o := n.owner
	o.mu.Lock()
	for len(n.inner.onewayTodo) > 0 {
		t := n.inner.onewayTodo[0]
		n.inner.onewayTodo = n.inner.onewayTodo[1:]
		o.mu.Unlock()
		t.cancel()
		o.mu.Lock()
	}
	for len(n.inner.deathList) > 0 {
		d := n.inner.deathList[0]
		n.inner.deathList = n.inner.deathList[1:]
		o.mu.Unlock()
		d.setDead()
		o.mu.Lock()
	}
	o.mu.Unlock()
}

// pendingOnewayFinished is Node::pending_oneway_finished: the oneway buffer
// was freed; deliver the next queued oneway.
func (n *Node) pendingOnewayFinished() {
	o := n.owner
	o.mu.Lock()
	if o.isDead {
		// Cleanup will happen in deferredRelease.
		o.mu.Unlock()
		return
	}
	var next *Transaction
	if l := n.inner.onewayTodo; len(l) > 0 {
		next = l[0]
		n.inner.onewayTodo = l[1:]
	}
	n.inner.hasOnewayTransaction = next != nil
	var failed *Transaction
	if next != nil {
		if err := o.pushWorkLocked(next); err != nil {
			// Process is dead: shouldn't happen given the isDead check.
			failed = next
		}
	}
	o.mu.Unlock()
	if failed != nil {
		failed.cancel()
	}
}

// doWorkLocked is Node::do_work_locked. Called with owner.mu held; it unlocks
// it before writing to the guest.
func (n *Node) doWorkLocked(w *returnWriter) (bool, error) {
	o := n.owner
	inner := &n.inner
	strong := inner.strong.count > 0
	hasStrong := inner.strong.hasCount
	weak := strong || inner.weak.count > 0
	hasWeak := inner.weak.hasCount

	if weak && !hasWeak {
		inner.weak.hasCount = true
		inner.activeIncRefs++
	}
	if strong && !hasStrong {
		inner.strong.hasCount = true
		inner.activeIncRefs++
	}

	noActiveIncRefs := inner.activeIncRefs == 0
	shouldDropWeak := noActiveIncRefs && (!weak && hasWeak)
	shouldDropStrong := noActiveIncRefs && (!strong && hasStrong)
	if shouldDropWeak {
		inner.weak.hasCount = false
	}
	if shouldDropStrong {
		inner.strong.hasCount = false
	}
	if noActiveIncRefs && !weak {
		// Remove the node if there are no references to it.
		inner.isDeleted = true
		o.removeNodeLocked(n)
	}
	o.mu.Unlock()

	if weak && !hasWeak {
		if err := n.write(w, linux.BR_INCREFS); err != nil {
			return false, err
		}
	}
	if strong && !hasStrong {
		if err := n.write(w, linux.BR_ACQUIRE); err != nil {
			return false, err
		}
	}
	if shouldDropStrong {
		if err := n.write(w, linux.BR_RELEASE); err != nil {
			return false, err
		}
	}
	if shouldDropWeak {
		if err := n.write(w, linux.BR_DECREFS); err != nil {
			return false, err
		}
	}
	return true, nil
}

// doWork implements work.
func (n *Node) doWork(_ *Thread, w *returnWriter) (bool, error) {
	o := n.owner
	o.mu.Lock()
	ds := &n.inner.delivery
	if ds.hasPushedWrapper {
		// The wrapper is a strong zero2one increment and takes precedence.
		ds.hasPushedNode = false
		ds.hasWeakZero2one = false
		o.mu.Unlock()
		return true, nil
	}
	ds.nodeDone()
	if n.inner.isDeleted {
		// Nothing is pending for a deleted node, and userspace may already
		// have reused its address for a new node.
		o.mu.Unlock()
		return true, nil
	}
	return n.doWorkLocked(w)
}

// cancel implements work: only BINDER_THREAD_EXIT, not process exit, moves the
// node on, so the refcount update is still delivered.
func (n *Node) cancel() {
	o := n.owner
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.isDead {
		return
	}
	if n.inner.isDeleted {
		// A deleted node has nothing to deliver, so don't requeue it.
		n.inner.delivery.nodeDone()
		return
	}
	_ = o.pushWorkLocked(n)
}

func (n *Node) shouldSyncWakeup() bool { return false }

func (c *critIncrWrapper) doWork(_ *Thread, w *returnWriter) (bool, error) {
	n := c.node
	o := n.owner
	o.mu.Lock()
	ds := &n.inner.delivery
	ds.hasPushedWrapper = false
	ds.hasStrongZero2one = false
	return n.doWorkLocked(w)
}

func (c *critIncrWrapper) cancel() {
	n := c.node
	o := n.owner
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.isDead {
		return
	}
	ds := &n.inner.delivery
	ds.hasPushedWrapper = false
	ds.hasWeakZero2one = false
	if !ds.hasPushedNode {
		ds.hasPushedNode = true
		_ = o.pushWorkLocked(n)
	} else {
		ds.hasStrongZero2one = false
	}
}

func (c *critIncrWrapper) shouldSyncWakeup() bool { return false }

// NodeRef is a counted reference to a node held by a handle table entry (or
// by a transaction's target). Explicit release replaces Rust's Drop.
type nodeRef struct {
	node *Node
	// The counts this ref added to the node (at most 1 each) and the counts
	// userspace holds on the handle.
	strongNodeCount, weakNodeCount uint64
	strongCount, weakCount         uint64
}

func newNodeRef(node *Node, strongCount, weakCount uint64) *nodeRef {
	return &nodeRef{
		node:            node,
		strongNodeCount: strongCount,
		weakNodeCount:   weakCount,
		strongCount:     strongCount,
		weakCount:       weakCount,
	}
}

// absorb is NodeRef::absorb: other, a ref to the same node, is merged in.
func (r *nodeRef) absorb(other *nodeRef) {
	if r.node != other.node {
		panic("binder: absorb called with differing nodes")
	}
	r.strongNodeCount += other.strongNodeCount
	r.weakNodeCount += other.weakNodeCount
	r.strongCount += other.strongCount
	r.weakCount += other.weakCount
	other.strongCount, other.weakCount = 0, 0
	other.strongNodeCount, other.weakNodeCount = 0, 0

	if r.strongNodeCount >= 2 || r.weakNodeCount >= 2 {
		o := r.node.owner
		o.mu.Lock()
		inner := &r.node.inner
		if r.strongNodeCount >= 2 {
			inner.strong.count -= r.strongNodeCount - 1
			r.strongNodeCount = 1
		}
		if r.weakNodeCount >= 2 {
			inner.weak.count -= r.weakNodeCount - 1
			r.weakNodeCount = 1
		}
		o.mu.Unlock()
	}
}

// getCount is NodeRef::get_count.
func (r *nodeRef) getCount() (strong, weak uint64) { return r.strongCount, r.weakCount }

// clone is NodeRef::clone: a new ref to the same node.
func (r *nodeRef) clone(strong bool) (*nodeRef, error) {
	if strong && r.strongCount == 0 {
		// Tried to use a weak ref as a strong ref.
		return nil, linuxerr.EINVAL
	}
	o := r.node.owner
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.newNodeRefLocked(r.node, strong, nil), nil
}

// update is NodeRef::update: it applies one userspace increment or decrement
// and reports whether the handle can now be removed.
func (r *nodeRef) update(inc, strong bool) bool {
	if strong && r.strongCount == 0 {
		return false
	}
	count, nodeCount, otherCount := &r.weakCount, &r.weakNodeCount, r.strongCount
	if strong {
		count, nodeCount, otherCount = &r.strongCount, &r.strongNodeCount, r.weakCount
	}
	if inc {
		if *count == 0 {
			*nodeCount = 1
			r.node.updateRefcount(true, 1, strong)
		}
		*count++
		return false
	}
	if *count == 0 {
		// Invalid decrement on the ref.
		return false
	}
	*count--
	if *count == 0 {
		r.node.updateRefcount(false, *nodeCount, strong)
		*nodeCount = 0
		return otherCount == 0
	}
	return false
}

// release is the Drop of a NodeRef: it gives the node counts back.
func (r *nodeRef) release() {
	if r == nil {
		return
	}
	if r.strongNodeCount > 0 {
		r.node.updateRefcount(false, r.strongNodeCount, true)
		r.strongNodeCount = 0
	}
	if r.weakNodeCount > 0 {
		r.node.updateRefcount(false, r.weakNodeCount, false)
		r.weakNodeCount = 0
	}
}

// nodeDeath is a death notification request on a ref (NodeDeath).
//
// A nodeDeath can be on the node's death list, on a work list (queued) and on
// the process's delivered list at the same time, each tracked separately.
type nodeDeath struct {
	node    *Node
	process *Process
	cookie  uint64

	mu               sync.Mutex
	dead             bool
	cleared          bool
	notificationDone bool
	aborted          bool
	// queued: on a work list (guarded by mu; cleared when delivered).
	queued bool
	// delivered: on process.deliveredDeaths (guarded by process.mu).
	delivered bool
}

func newNodeDeath(node *Node, process *Process, cookie uint64) *nodeDeath {
	return &nodeDeath{node: node, process: process, cookie: cookie}
}

// tryQueue claims the death's single work-list slot.
func (d *nodeDeath) tryQueue() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.queued {
		return false
	}
	d.queued = true
	return true
}

// setCleared is NodeDeath::set_cleared: it reports whether a work item must be
// queued (BR_CLEAR_DEATH_NOTIFICATION_DONE).
func (d *nodeDeath) setCleared(abort bool) bool {
	d.mu.Lock()
	if abort {
		d.aborted = true
	}
	if d.cleared {
		d.mu.Unlock()
		return false
	}
	d.cleared = true
	needsRemoval := !d.dead
	needsQueueing := !d.dead || d.notificationDone
	d.mu.Unlock()

	// Remove the death notification from the node.
	if needsRemoval {
		o := d.node.owner
		o.mu.Lock()
		d.node.removeDeathLocked(d)
		o.mu.Unlock()
	}
	return needsQueueing
}

// setNotificationDone is NodeDeath::set_notification_done.
func (d *nodeDeath) setNotificationDone(th *Thread) {
	d.mu.Lock()
	d.notificationDone = true
	needsQueueing := d.cleared
	d.mu.Unlock()
	if needsQueueing && d.tryQueue() {
		_ = th.pushWorkIfLooper(d)
	}
}

// setDead is NodeDeath::set_dead: the node's process died.
func (d *nodeDeath) setDead() {
	d.mu.Lock()
	needsQueueing := !d.cleared
	if needsQueueing {
		d.dead = true
	}
	d.mu.Unlock()
	if needsQueueing && d.tryQueue() {
		// Nothing else to do if the target process is dead too.
		_ = d.process.pushWork(d)
	}
}

func (d *nodeDeath) doWork(_ *Thread, w *returnWriter) (bool, error) {
	d.mu.Lock()
	d.queued = false
	if d.aborted {
		d.mu.Unlock()
		return true, nil
	}
	done := d.cleared && (!d.dead || d.notificationDone)
	d.mu.Unlock()

	cmd := uint32(linux.BR_CLEAR_DEATH_NOTIFICATION_DONE)
	if !done {
		p := d.process
		p.mu.Lock()
		d.mu.Lock()
		if d.aborted {
			d.mu.Unlock()
			p.mu.Unlock()
			return true, nil
		}
		// Still holding d.mu, so it cannot be aborted while it is added to
		// the delivered list.
		p.deathDeliveredLocked(d)
		d.mu.Unlock()
		p.mu.Unlock()
		cmd = linux.BR_DEAD_BINDER
	}
	if err := w.writeCode(cmd); err != nil {
		return false, err
	}
	if err := w.writePayload(le64(d.cookie)); err != nil {
		return false, err
	}
	// BR_DEAD_BINDER can cause transactions, so stop processing work items.
	return cmd != linux.BR_DEAD_BINDER, nil
}

func (d *nodeDeath) cancel() {
	d.mu.Lock()
	d.queued = false
	d.mu.Unlock()
}

func (d *nodeDeath) shouldSyncWakeup() bool { return false }
