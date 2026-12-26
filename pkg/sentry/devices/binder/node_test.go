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
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostarch"
)

// bufOut is the read buffer of a test: returnWriter output.
type bufOut struct{ b []byte }

func (o *bufOut) CopyOutBytes(addr hostarch.Addr, src []byte) (int, error) {
	end := int(addr) + len(src)
	for len(o.b) < end {
		o.b = append(o.b, 0)
	}
	copy(o.b[addr:], src)
	return len(src), nil
}

// bufIn is guest memory of a test: userReader input.
type bufIn struct{ b []byte }

func (i *bufIn) CopyInBytes(addr hostarch.Addr, dst []byte) (int, error) {
	copy(dst, i.b[addr:])
	return len(dst), nil
}

type brCmd struct {
	cmd     uint32
	payload []byte
}

// decode splits a read buffer into BR_ commands.
func decode(b []byte) []brCmd {
	var out []brCmd
	for len(b) >= 4 {
		cmd := hostarch.ByteOrder.Uint32(b)
		n := int(linux.IOC_SIZE(cmd))
		out = append(out, brCmd{cmd: cmd, payload: b[4 : 4+n]})
		b = b[4+n:]
	}
	return out
}

func newTestProc() (*Process, *Thread) {
	p := newProcess(NewContext("test"), nil, nil)
	th := newThread(1, p, nil)
	p.threads[1] = th
	return p, th
}

// deliver runs a work item as a read would and returns the BR_ commands.
func deliver(t *testing.T, w work, th *Thread) []brCmd {
	t.Helper()
	out := &bufOut{}
	more, err := w.doWork(th, &returnWriter{out: out, n: 4096})
	if err != nil || !more {
		t.Fatalf("doWork: more %v, err %v", more, err)
	}
	return decode(out.b)
}

func wantCmds(t *testing.T, got []brCmd, want ...uint32) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d commands %v, want %d %v", len(got), got, len(want), want)
	}
	for i, c := range got {
		if c.cmd != want[i] {
			t.Errorf("command %d: got %#x, want %#x", i, c.cmd, want[i])
		}
	}
}

func popThreadWork(th *Thread) work { return th.popWorkEvenIfDeferred() }

func TestNodeStrongZeroToOne(t *testing.T) {
	p, th := newTestProc()
	ref, err := p.getNode(0x10, 0x20, 0, true, th)
	if err != nil {
		t.Fatal(err)
	}
	n := ref.node
	w := popThreadWork(th)
	if w != work(n) {
		t.Fatalf("queued work %v, want the node", w)
	}
	cmds := deliver(t, w, th)
	wantCmds(t, cmds, linux.BR_INCREFS, linux.BR_ACQUIRE)
	for _, c := range cmds {
		if hostarch.ByteOrder.Uint64(c.payload) != 0x10 || hostarch.ByteOrder.Uint64(c.payload[8:]) != 0x20 {
			t.Errorf("payload %x, want ptr 0x10 cookie 0x20", c.payload)
		}
	}

	// Acking both increments leaves the node alone: it is still referenced.
	p.mu.Lock()
	push1, push2 := n.incRefDoneLocked(false), n.incRefDoneLocked(true)
	extra := n.incRefDoneLocked(true)
	p.mu.Unlock()
	if push1 || push2 || extra {
		t.Errorf("incRefDone pushed: %v %v %v", push1, push2, extra)
	}

	// Dropping the last ref queues BR_RELEASE and BR_DECREFS and deletes the node.
	ref.release()
	w = p.getWork()
	if w != work(n) {
		t.Fatalf("queued work %v, want the node", w)
	}
	wantCmds(t, deliver(t, w, th), linux.BR_RELEASE, linux.BR_DECREFS)
	if len(p.nodes) != 0 {
		t.Errorf("node not removed: %d nodes", len(p.nodes))
	}
}

func TestNodeDecrementWaitsForAck(t *testing.T) {
	p, th := newTestProc()
	ref, _ := p.getNode(0x10, 0x20, 0, true, th)
	n := ref.node
	wantCmds(t, deliver(t, popThreadWork(th), th), linux.BR_INCREFS, linux.BR_ACQUIRE)

	// The ref goes away before userspace acked: nothing is sent yet.
	ref.release()
	w := p.getWork()
	if w == nil {
		t.Fatal("node not queued")
	}
	wantCmds(t, deliver(t, w, th))
	if len(p.nodes) != 1 {
		t.Errorf("node removed while increments are active")
	}

	// The first ack changes nothing; the second schedules the decrements.
	p.mu.Lock()
	first := n.incRefDoneLocked(false)
	second := n.incRefDoneLocked(true)
	p.mu.Unlock()
	if first || !second {
		t.Fatalf("incRefDone pushes: %v %v, want false true", first, second)
	}
	if err := p.pushWork(n); err != nil {
		t.Fatal(err)
	}
	wantCmds(t, deliver(t, p.getWork(), th), linux.BR_RELEASE, linux.BR_DECREFS)
	if len(p.nodes) != 0 {
		t.Errorf("node not removed")
	}
}

func TestNodeWeakThenStrongUsesWrapper(t *testing.T) {
	p, th1 := newTestProc()
	th2 := newThread(2, p, nil)
	weak, _ := p.getNode(0x10, 0x20, 0, false, th1)
	n := weak.node
	// The node is queued on th1 for the weak increment; the strong increment
	// of another thread must be delivered to that thread, through a wrapper.
	strong, _ := p.getNode(0x10, 0x20, 0, true, th2)
	w2 := popThreadWork(th2)
	if _, ok := w2.(*critIncrWrapper); !ok {
		t.Fatalf("second increment queued %T, want a critIncrWrapper", w2)
	}
	// The node entry on th1 now does nothing: the wrapper took over.
	wantCmds(t, deliver(t, popThreadWork(th1), th1))
	wantCmds(t, deliver(t, w2, th2), linux.BR_INCREFS, linux.BR_ACQUIRE)
	if n.inner.delivery != (deliveryState{}) {
		t.Errorf("delivery state %+v not idle", n.inner.delivery)
	}
	weak.release()
	strong.release()
}

func TestNodeRefUpdate(t *testing.T) {
	p, th := newTestProc()
	ref, _ := p.getNode(1, 2, 0, true, th)
	n := ref.node
	// A strong ref (count 1): ACQUIRE adds, RELEASE removes; the node count is 1.
	if ref.update(true, true) {
		t.Error("acquire reported removable")
	}
	if s, w := ref.getCount(); s != 2 || w != 0 {
		t.Errorf("counts %d/%d, want 2/0", s, w)
	}
	if ref.update(false, true) {
		t.Error("first release reported removable")
	}
	// The weak side has no count: a weak decrement is invalid and ignored.
	if ref.update(false, false) {
		t.Error("invalid decrement reported removable")
	}
	// INCREFS makes a weak count; the last strong release does not remove the ref.
	ref.update(true, false)
	if ref.update(false, true) {
		t.Error("release with a weak count left reported removable")
	}
	if !ref.update(false, false) {
		t.Error("last decrement not reported removable")
	}
	p.mu.Lock()
	if n.inner.strong.count != 0 || n.inner.weak.count != 0 {
		t.Errorf("node counts %d/%d, want 0/0", n.inner.strong.count, n.inner.weak.count)
	}
	p.mu.Unlock()
	// A strong update on a weak-only ref is refused.
	weak, _ := p.getNode(1, 2, 0, false, th)
	if weak.update(true, true) {
		t.Error("strong update of a weak ref succeeded")
	}
	weak.release()
}

func TestNodeRefAbsorb(t *testing.T) {
	p, th := newTestProc()
	a, _ := p.getNode(1, 2, 0, true, th)
	b, _ := p.getNode(1, 2, 0, true, th)
	n := a.node
	p.mu.Lock()
	if n.inner.strong.count != 2 {
		t.Fatalf("node strong count %d, want 2", n.inner.strong.count)
	}
	p.mu.Unlock()
	a.absorb(b)
	if s, _ := a.getCount(); s != 2 {
		t.Errorf("user count %d, want 2", s)
	}
	p.mu.Lock()
	if n.inner.strong.count != 1 {
		t.Errorf("node strong count %d after absorb, want 1 (one per ref)", n.inner.strong.count)
	}
	p.mu.Unlock()
	b.release() // absorbed: no counts left
	a.release()
	if n.inner.strong.count != 0 {
		t.Errorf("node strong count %d after release, want 0", n.inner.strong.count)
	}
}

func TestHandleAllocation(t *testing.T) {
	owner, oth := newTestProc()
	p, _ := newTestProc()
	mkref := func(ptr uint64) *nodeRef {
		r, err := owner.getNode(ptr, 0, 0, true, oth)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	h1, err := p.insertOrUpdateHandle(mkref(1), false)
	if err != nil || h1 != 1 {
		t.Fatalf("first handle %d, %v; want 1", h1, err)
	}
	h2, _ := p.insertOrUpdateHandle(mkref(2), false)
	h3, _ := p.insertOrUpdateHandle(mkref(3), false)
	if h2 != 2 || h3 != 3 {
		t.Fatalf("handles %d %d, want 2 3", h2, h3)
	}
	// The same node gets the same handle, with the counts merged.
	again, _ := p.insertOrUpdateHandle(mkref(2), false)
	if again != 2 {
		t.Errorf("same node got handle %d, want 2", again)
	}
	// Handle 0 is the context manager's.
	h0, _ := p.insertOrUpdateHandle(mkref(9), true)
	if h0 != 0 {
		t.Errorf("manager handle %d, want 0", h0)
	}
	// Releasing a handle frees its number: the lowest unused one is reused.
	if err := p.updateRef(1, false, true); err != nil {
		t.Fatal(err)
	}
	if _, err := p.getNodeFromHandle(1, true); err == nil {
		t.Error("handle 1 still valid after the last release")
	}
	h4, _ := p.insertOrUpdateHandle(mkref(4), false)
	if h4 != 1 {
		t.Errorf("reused handle %d, want 1", h4)
	}
	// Handle 2 took two acquires: one release keeps it.
	if err := p.updateRef(2, false, true); err != nil {
		t.Fatal(err)
	}
	if _, err := p.getNodeFromHandle(2, true); err != nil {
		t.Errorf("handle 2 gone after one of two releases: %v", err)
	}
	// A manager-less non-manager insert never takes 0 even if free.
	p2, _ := newTestProc()
	if h, _ := p2.insertOrUpdateHandle(mkref(7), false); h != 1 {
		t.Errorf("non-manager first handle %d, want 1", h)
	}
}

// deathSetup returns an owner process with a node, a holder process with a
// handle to it, and the handle.
func deathSetup(t *testing.T) (owner, holder *Process, hth *Thread, handle uint32, n *Node) {
	t.Helper()
	owner, oth := newTestProc()
	holder, hth = newTestProc()
	ref, err := owner.getNode(5, 6, 0, true, oth)
	if err != nil {
		t.Fatal(err)
	}
	n = ref.node
	handle, err = holder.insertOrUpdateHandle(ref, false)
	if err != nil {
		t.Fatal(err)
	}
	return
}

func deathReq(handle uint32, cookie uint64) *userReader {
	b := make([]byte, 12)
	hostarch.ByteOrder.PutUint32(b, handle)
	hostarch.ByteOrder.PutUint64(b[4:], cookie)
	return &userReader{in: &bufIn{b: b}, n: 12}
}

func TestDeathNotification(t *testing.T) {
	owner, holder, hth, handle, n := deathSetup(t)
	if err := holder.requestDeath(deathReq(handle, 0xc0de)); err != nil {
		t.Fatal(err)
	}
	if len(n.inner.deathList) != 1 {
		t.Fatalf("death list has %d entries", len(n.inner.deathList))
	}
	// The owner dies: its nodes release, the holder is told.
	owner.deferredRelease()
	w := holder.getWork()
	if w == nil {
		t.Fatal("no death notification queued")
	}
	cmds := deliver2(t, w, hth, false)
	wantCmds(t, cmds, linux.BR_DEAD_BINDER)
	if c := hostarch.ByteOrder.Uint64(cmds[0].payload); c != 0xc0de {
		t.Errorf("cookie %#x, want 0xc0de", c)
	}
	if len(holder.deliveredDeaths) != 1 {
		t.Fatalf("delivered deaths %d, want 1", len(holder.deliveredDeaths))
	}
	// BC_DEAD_BINDER_DONE retires it; clearing then sends the done notification.
	holder.deadBinderDone(0xc0de, hth)
	if len(holder.deliveredDeaths) != 0 {
		t.Errorf("notification still delivered after DEAD_BINDER_DONE")
	}
	if err := holder.clearDeath(deathReq(handle, 0xc0de), hth); err != nil {
		t.Fatal(err)
	}
	// The clear's work is queued to the thread (or the process).
	var cw work = hth.popWorkEvenIfDeferred()
	if cw == nil {
		cw = holder.getWork()
	}
	if cw == nil {
		t.Fatal("no clear notification queued")
	}
	wantCmds(t, deliver(t, cw, hth), linux.BR_CLEAR_DEATH_NOTIFICATION_DONE)
}

func TestDeathRequestOnDeadNode(t *testing.T) {
	owner, holder, hth, handle, _ := deathSetup(t)
	owner.deferredRelease()
	if err := holder.requestDeath(deathReq(handle, 7)); err != nil {
		t.Fatal(err)
	}
	w := holder.getWork()
	if w == nil {
		t.Fatal("no immediate death notification")
	}
	wantCmds(t, deliver2(t, w, hth, false), linux.BR_DEAD_BINDER)
}

func TestDeathClearedBeforeDeath(t *testing.T) {
	owner, holder, hth, handle, n := deathSetup(t)
	holder.requestDeath(deathReq(handle, 1))
	// A wrong cookie is ignored; the right one clears and queues the done.
	holder.clearDeath(deathReq(handle, 2), hth)
	if len(n.inner.deathList) != 1 {
		t.Fatalf("a wrong cookie cleared the request")
	}
	holder.clearDeath(deathReq(handle, 1), hth)
	if len(n.inner.deathList) != 0 {
		t.Fatalf("death still registered after clearing")
	}
	var cw work = hth.popWorkEvenIfDeferred()
	if cw == nil {
		cw = holder.getWork()
	}
	if cw == nil {
		t.Fatal("no clear notification queued")
	}
	wantCmds(t, deliver(t, cw, hth), linux.BR_CLEAR_DEATH_NOTIFICATION_DONE)
	// The owner's death after that notifies nobody.
	owner.deferredRelease()
	if w := holder.getWork(); w != nil {
		t.Errorf("work queued after the request was cleared: %T", w)
	}
}

// deliver2 is deliver for items that stop the read loop.
func deliver2(t *testing.T, w work, th *Thread, more bool) []brCmd {
	t.Helper()
	out := &bufOut{}
	got, err := w.doWork(th, &returnWriter{out: out, n: 4096})
	if err != nil || got != more {
		t.Fatalf("doWork: more %v (want %v), err %v", got, more, err)
	}
	return decode(out.b)
}
