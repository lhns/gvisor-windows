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
// BINDER_WRITE_READ half of Thread (write, read, write_read); see also
// binder_ioctl_write_read in binder.c (v7.0).

// sub returns a - b, or 0 if b > a (saturating_sub).
func sub(a, b uint64) uint64 {
	if b > a {
		return 0
	}
	return a - b
}

// write is Thread::write: it executes the BC_ commands of the write buffer.
// req.WriteConsumed is advanced by the commands that completed.
func (th *Thread) write(t *kernel.Task, req *linux.BinderWriteRead) error {
	r := newUserReader(t, hostarch.Addr(req.WriteBuffer+req.WriteConsumed), sub(req.WriteSize, req.WriteConsumed))
	p := th.process
	for r.len() >= 4 && th.returnWorkUnused() {
		before := r.len()
		cmd, err := r.readU32()
		if err != nil {
			return err
		}
		switch cmd {
		case linux.BC_TRANSACTION, linux.BC_TRANSACTION_SG, linux.BC_REPLY, linux.BC_REPLY_SG:
			if err := th.transaction(t, cmd, r); err != nil {
				return err
			}
		case linux.BC_FREE_BUFFER:
			ptr, err := r.readU64()
			if err != nil {
				return err
			}
			if buf := p.bufferGet(ptr); buf != nil {
				if buf.looperNeedReturnOnFree() {
					th.mu.Lock()
					th.inner.looperNeedReturn = true
					th.mu.Unlock()
				}
				buf.free(t)
			}
		case linux.BC_INCREFS, linux.BC_ACQUIRE, linux.BC_RELEASE, linux.BC_DECREFS:
			handle, err := r.readU32()
			if err != nil {
				return err
			}
			inc := cmd == linux.BC_INCREFS || cmd == linux.BC_ACQUIRE
			strong := cmd == linux.BC_ACQUIRE || cmd == linux.BC_RELEASE
			if err := p.updateRef(handle, inc, strong); err != nil {
				return err
			}
		case linux.BC_INCREFS_DONE:
			if err := p.incRefDone(r, false); err != nil {
				return err
			}
		case linux.BC_ACQUIRE_DONE:
			if err := p.incRefDone(r, true); err != nil {
				return err
			}
		case linux.BC_REQUEST_DEATH_NOTIFICATION:
			if err := p.requestDeath(r); err != nil {
				return err
			}
		case linux.BC_CLEAR_DEATH_NOTIFICATION:
			if err := p.clearDeath(r, th); err != nil {
				return err
			}
		case linux.BC_DEAD_BINDER_DONE:
			cookie, err := r.readU64()
			if err != nil {
				return err
			}
			p.deadBinderDone(cookie, th)
		case linux.BC_REGISTER_LOOPER:
			valid := p.registerThread()
			th.mu.Lock()
			th.inner.looperRegister(valid)
			th.mu.Unlock()
		case linux.BC_ENTER_LOOPER:
			th.mu.Lock()
			th.inner.looperEnter()
			th.mu.Unlock()
		case linux.BC_EXIT_LOOPER:
			th.mu.Lock()
			th.inner.looperExit()
			th.mu.Unlock()
		default:
			// Unknown command, also the ones of freezing and the obsolete
			// BC_ATTEMPT_ACQUIRE and BC_ACQUIRE_RESULT.
			return linuxerr.EINVAL
		}
		// Update the number of bytes consumed.
		req.WriteConsumed += before - r.len()
	}
	return nil
}

func (th *Thread) returnWorkUnused() bool {
	th.mu.Lock()
	defer th.mu.Unlock()
	return th.inner.returnWork.isUnused()
}

// read is Thread::read: it fills the read buffer with BR_ commands from the
// thread's and the process's work.
func (th *Thread) read(t *kernel.Task, req *linux.BinderWriteRead, wait bool) error {
	readLen := sub(req.ReadSize, req.ReadConsumed)
	w := &returnWriter{out: t, addr: hostarch.Addr(req.ReadBuffer + req.ReadConsumed), n: readLen}

	th.mu.Lock()
	inPool := th.inner.isLooper()
	useProcQueue := th.inner.shouldUseProcessWorkQueue()
	th.mu.Unlock()

	getter := th.getWorkLocal
	if useProcQueue {
		getter = th.getWork
	}

	// Reserve room at the beginning of the read buffer for BR_SPAWN_LOOPER.
	hasNoopPlaceholder := false
	if req.ReadConsumed == 0 {
		if err := w.writeCode(linux.BR_NOOP); err != nil {
			return err
		}
		hasNoopPlaceholder = true
	}

	// Loop doing work while there is room in the buffer.
	initialLen := w.len()
	for w.len() >= linux.SizeOfBinderTransactionDataSecctx+4 {
		item, err := getter(t, wait && initialLen == w.len())
		if err != nil {
			// Propagate the error if nothing else was written.
			if initialLen == w.len() {
				return err
			}
			break
		}
		if item == nil {
			break
		}
		more, err := item.doWork(th, w)
		if err != nil {
			return err
		}
		if !more {
			break
		}
	}

	req.ReadConsumed += readLen - w.len()

	// Write BR_SPAWN_LOOPER if the process needs more threads for its pool.
	if hasNoopPlaceholder && inPool && th.process.needsThread() {
		if _, err := t.CopyOutBytes(hostarch.Addr(req.ReadBuffer), le32(linux.BR_SPAWN_LOOPER)); err != nil {
			return err
		}
	}
	return nil
}

// writeRead is Thread::write_read: BINDER_WRITE_READ at addr.
func (th *Thread) writeRead(t *kernel.Task, addr hostarch.Addr, wait bool) error {
	buf := make([]byte, linux.SizeOfBinderWriteRead)
	if _, err := t.CopyInBytes(addr, buf); err != nil {
		return err
	}
	var req linux.BinderWriteRead
	req.UnmarshalBytes(buf)

	writeBack := func() error {
		req.MarshalBytes(buf)
		_, err := t.CopyOutBytes(addr, buf)
		return err
	}

	// Go through the write buffer.
	if req.WriteSize > 0 {
		if err := th.write(t, &req); err != nil {
			req.ReadConsumed = 0
			if werr := writeBack(); werr != nil {
				return werr
			}
			th.mu.Lock()
			th.inner.looperNeedReturn = false
			th.mu.Unlock()
			return err
		}
	}

	// Go through the work queue.
	var ret error
	if req.ReadSize > 0 {
		ret = th.read(t, &req, wait)
	}

	// Write the request back so that the consumed fields are visible.
	if err := writeBack(); err != nil {
		return err
	}
	th.mu.Lock()
	th.inner.looperNeedReturn = false
	th.mu.Unlock()
	return ret
}
