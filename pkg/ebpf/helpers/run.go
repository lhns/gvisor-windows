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

package helpers

import (
	"gvisor.dev/gvisor/pkg/ebpf/ctx"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
	"gvisor.dev/gvisor/pkg/errors"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// Helper bodies. Follow kernel/bpf/helpers.c, kernel/bpf/ringbuf.c and
// net/core/filter.c at Linux v7.0. Arguments the verifier already checked are
// re-checked through Env; a failure returns ok=false (a defect).

func scalar(v uint64) (Value, bool) { return Value{Val: v}, true }

// negErrno is -errno as the 64-bit helper result.
func negErrno(e *errors.Error) uint64 { return uint64(-int64(e.Errno())) }

func errToRet(err error) uint64 {
	if e, ok := err.(*errors.Error); ok {
		return negErrno(e)
	}
	return negErrno(linuxerr.EINVAL)
}

// scratch returns a n-byte buffer, on the stack when it is small.
func scratch(small []byte, n int) []byte {
	if n <= len(small) {
		return small[:n]
	}
	return make([]byte, n)
}

func progMap(env Env, v Value) (maps.ProgMap, bool) {
	m, ok := env.Map(v)
	if !ok {
		return nil, false
	}
	pm, ok := m.(maps.ProgMap)
	return pm, ok
}

func runMapLookup(env Env, a [5]Value) (Value, bool) {
	m, ok := progMap(env, a[0])
	if !ok {
		return Value{}, false
	}
	var kb [64]byte
	key := scratch(kb[:], int(m.Spec().KeySize))
	if !env.Read(a[1], key) {
		return Value{}, false
	}
	mem := m.LookupProg(key, env.CPU())
	if mem == nil {
		return scalar(0)
	}
	return env.MapValue(mem), true
}

func runMapUpdate(env Env, a [5]Value) (Value, bool) {
	m, ok := progMap(env, a[0])
	if !ok {
		return Value{}, false
	}
	spec := m.Spec()
	var kb, vb [64]byte
	key := scratch(kb[:], int(spec.KeySize))
	val := scratch(vb[:], int(spec.ValueSize))
	if !env.Read(a[1], key) || !env.Read(a[2], val) {
		return Value{}, false
	}
	if err := m.UpdateProg(key, val, a[3].Val, env.CPU()); err != nil {
		return scalar(errToRet(err))
	}
	return scalar(0)
}

func runMapDelete(env Env, a [5]Value) (Value, bool) {
	m, ok := progMap(env, a[0])
	if !ok {
		return Value{}, false
	}
	var kb [64]byte
	key := scratch(kb[:], int(m.Spec().KeySize))
	if !env.Read(a[1], key) {
		return Value{}, false
	}
	if err := m.DeleteProg(key); err != nil {
		return scalar(errToRet(err))
	}
	return scalar(0)
}

func runKtimeGetNS(env Env, _ [5]Value) (Value, bool) {
	c, ok := env.Ctx().(ctx.Clock)
	if !ok {
		return Value{}, false
	}
	return scalar(c.MonotonicNS())
}

func runKtimeGetBootNS(env Env, _ [5]Value) (Value, bool) {
	c, ok := env.Ctx().(ctx.Clock)
	if !ok {
		return Value{}, false
	}
	return scalar(c.BootNS())
}

func runGetSMPProcessorID(env Env, _ [5]Value) (Value, bool) {
	return scalar(uint64(uint32(env.CPU())))
}

// task is the current task's ids; ok false when the hook has none, which
// Linux reports as -EINVAL ("if (unlikely(!task))").
func task(env Env) (tgid, pid, uid, gid uint32, ok bool, defect bool) {
	t, has := env.Ctx().(ctx.TaskInfo)
	if !has {
		return 0, 0, 0, 0, false, true
	}
	tgid, pid, uid, gid, ok = t.CurrentTask()
	return tgid, pid, uid, gid, ok, false
}

func runGetCurrentPidTgid(env Env, _ [5]Value) (Value, bool) {
	tgid, pid, _, _, ok, defect := task(env)
	if defect {
		return Value{}, false
	}
	if !ok {
		return scalar(negErrno(linuxerr.EINVAL))
	}
	return scalar(uint64(tgid)<<32 | uint64(pid))
}

func runGetCurrentUIDGid(env Env, _ [5]Value) (Value, bool) {
	_, _, uid, gid, ok, defect := task(env)
	if defect {
		return Value{}, false
	}
	if !ok {
		return scalar(negErrno(linuxerr.EINVAL))
	}
	return scalar(uint64(gid)<<32 | uint64(uid))
}

// runGetSocketCookie: 0 without a socket, also when the context has no
// socket support (skb->sk == NULL).
func runGetSocketCookie(env Env, _ [5]Value) (Value, bool) {
	if s, ok := env.Ctx().(ctx.SocketInfo); ok {
		return scalar(s.SocketCookie())
	}
	return scalar(0)
}

// runGetSocketUID: overflowuid unless there is a full socket.
func runGetSocketUID(env Env, _ [5]Value) (Value, bool) {
	if s, ok := env.Ctx().(ctx.SocketInfo); ok {
		if uid, ok := s.SocketUID(); ok {
			return scalar(uint64(uid))
		}
	}
	return scalar(ctx.OverflowUID)
}

// BPF_HDR_START_MAC and BPF_HDR_START_NET.
const (
	hdrStartMAC = 0
	hdrStartNet = 1
)

const chunk = 4096

var zeros [chunk]byte

// writeAll copies data (or n zero bytes when data is nil) to dst in chunks,
// so the length the program passed never sizes an allocation.
func writeAll(env Env, dst Value, data []byte, n uint32) bool {
	for off := uint32(0); off < n; off += chunk {
		end := min(off+chunk, n)
		src := zeros[:end-off]
		if data != nil {
			src = data[off:end]
		}
		d := dst
		d.Val += uint64(off)
		if !env.Write(d, src) {
			return false
		}
	}
	return true
}

// runSkbLoadBytesRelative is bpf_skb_load_bytes_relative: offset, len and
// start_header are u32; every failure zeroes the buffer and returns -EFAULT.
func runSkbLoadBytesRelative(env Env, a [5]Value) (Value, bool) {
	h, ok := env.Ctx().(ctx.SkbHeaders)
	if !ok {
		return Value{}, false
	}
	offset, n, start := uint32(a[1].Val), uint32(a[3].Val), uint32(a[4].Val)
	var hdr []byte
	good := offset <= 0xffff
	if good {
		switch start {
		case hdrStartMAC:
			hdr, good = h.MACHeader()
		case hdrStartNet:
			hdr, good = h.NetworkHeader()
		default:
			good = false
		}
	}
	if good && uint64(offset)+uint64(n) <= uint64(len(hdr)) {
		if !writeAll(env, a[2], hdr[offset:uint64(offset)+uint64(n)], n) {
			return Value{}, false
		}
		return scalar(0)
	}
	if !writeAll(env, a[2], nil, n) {
		return Value{}, false
	}
	return scalar(negErrno(linuxerr.EFAULT))
}

// runRingbufReserve: non-zero flags give NULL, as does a record that does not
// fit.
func runRingbufReserve(env Env, a [5]Value) (Value, bool) {
	m, ok := env.Map(a[0])
	if !ok {
		return Value{}, false
	}
	rb, ok := m.(maps.Ringbuf)
	if !ok {
		return Value{}, false
	}
	if a[2].Val != 0 {
		return scalar(0)
	}
	rec, ok := rb.Reserve(a[1].Val)
	if !ok {
		return scalar(0)
	}
	return env.Reserved(rb, rec), true
}

func ringbufCommit(env Env, a [5]Value, discard bool) (Value, bool) {
	rb, rec, ok := env.Record(a[0])
	if !ok || !env.Release(a[0]) {
		return Value{}, false
	}
	rb.Submit(rec, discard, a[1].Val)
	return scalar(0)
}

func runRingbufSubmit(env Env, a [5]Value) (Value, bool)  { return ringbufCommit(env, a, false) }
func runRingbufDiscard(env Env, a [5]Value) (Value, bool) { return ringbufCommit(env, a, true) }
