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
)

// Ported from Linux drivers/android/binder/rust_binder_main.rs (mainline
// a79543c1): the work item interface, the return-buffer writer and the small
// helpers shared by the other files.

var lastDebugID atomic.Uint64

// nextDebugID returns a nonzero id, unique across the driver (next_debug_id).
func nextDebugID() uint64 { return lastDebugID.Add(1) }

// work is DeliverToRead: something queued for a thread or a process that is
// written to the read buffer of BINDER_WRITE_READ. A work item is on at most
// one list at a time; each implementation tracks that itself.
type work interface {
	// doWork writes the item to w. It returns false when the read loop must
	// stop after it (transactions and death notifications).
	doWork(th *Thread, w *returnWriter) (bool, error)
	// cancel is called when the item will never be delivered.
	cancel()
	// shouldSyncWakeup reports whether the woken thread should run in place of
	// the waker (only a hint upstream; unused here).
	shouldSyncWakeup() bool
}

// workList is a FIFO of work items. Not synchronized.
type workList struct {
	items []work
}

func (l *workList) len() int        { return len(l.items) }
func (l *workList) empty() bool     { return len(l.items) == 0 }
func (l *workList) pushBack(w work) { l.items = append(l.items, w) }

func (l *workList) popFront() work {
	if len(l.items) == 0 {
		return nil
	}
	w := l.items[0]
	l.items[0] = nil
	l.items = l.items[1:]
	if len(l.items) == 0 {
		l.items = nil
	}
	return w
}

// returnWriter is BinderReturnWriter: it writes BR_ commands to the read
// buffer of the calling task.
type returnWriter struct {
	// out is the calling task (an interface so that unit tests can use a
	// buffer).
	out interface {
		CopyOutBytes(hostarch.Addr, []byte) (int, error)
	}
	addr hostarch.Addr
	// n is the number of bytes left.
	n uint64
}

func (w *returnWriter) len() uint64 { return w.n }

func (w *returnWriter) write(b []byte) error {
	if uint64(len(b)) > w.n {
		return linuxerr.EFAULT
	}
	if _, err := w.out.CopyOutBytes(w.addr, b); err != nil {
		return err
	}
	w.addr += hostarch.Addr(len(b))
	w.n -= uint64(len(b))
	return nil
}

func (w *returnWriter) writeCode(code uint32) error { return w.write(le32(code)) }

func (w *returnWriter) writePayload(b []byte) error { return w.write(b) }

// userReader reads the sender's memory (UserSliceReader).
type userReader struct {
	// t is the task whose memory is read; in is t, or a buffer in unit tests.
	t  *kernel.Task
	in interface {
		CopyInBytes(hostarch.Addr, []byte) (int, error)
	}
	addr hostarch.Addr
	n    uint64
}

func newUserReader(t *kernel.Task, addr hostarch.Addr, n uint64) *userReader {
	return &userReader{t: t, in: t, addr: addr, n: n}
}

func (r *userReader) len() uint64 { return r.n }

func (r *userReader) read(n uint64) ([]byte, error) {
	if n > r.n {
		return nil, linuxerr.EFAULT
	}
	b := make([]byte, n)
	if n > 0 {
		if _, err := r.in.CopyInBytes(r.addr, b); err != nil {
			return nil, err
		}
	}
	r.addr += hostarch.Addr(n)
	r.n -= n
	return b, nil
}

func (r *userReader) skip(n uint64) error {
	if n > r.n {
		return linuxerr.EFAULT
	}
	r.addr += hostarch.Addr(n)
	r.n -= n
	return nil
}

func (r *userReader) readU32() (uint32, error) {
	b, err := r.read(4)
	if err != nil {
		return 0, err
	}
	return hostarch.ByteOrder.Uint32(b), nil
}

func (r *userReader) readU64() (uint64, error) {
	b, err := r.read(8)
	if err != nil {
		return 0, err
	}
	return hostarch.ByteOrder.Uint64(b), nil
}

func le32(v uint32) []byte {
	b := make([]byte, 4)
	hostarch.ByteOrder.PutUint32(b, v)
	return b
}

func le64(vs ...uint64) []byte {
	b := make([]byte, 8*len(vs))
	for i, v := range vs {
		hostarch.ByteOrder.PutUint64(b[8*i:], v)
	}
	return b
}

// ptrAlign and u64Align are ptr_align and u64_align (both 8 on 64-bit); they
// report false on overflow.
func ptrAlign(v uint64) (uint64, bool) {
	if v > ^uint64(0)-7 {
		return 0, false
	}
	return (v + 7) &^ 7, true
}

// deliverCode is DeliverCode: a bare BR_ code queued on a thread.
type deliverCode struct {
	code uint32
	skip atomic.Bool
}

func newDeliverCode(code uint32) *deliverCode { return &deliverCode{code: code} }

func (d *deliverCode) doWork(_ *Thread, w *returnWriter) (bool, error) {
	if !d.skip.Load() {
		if err := w.writeCode(d.code); err != nil {
			return false, err
		}
	}
	return true, nil
}

func (d *deliverCode) cancel()                {}
func (d *deliverCode) shouldSyncWakeup() bool { return false }

var _ = linux.BR_OK
