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

package verifier

// Tests of helper calls (ADR 0080 stage 2c). Every expectation is derived
// from the a79543c1 source by hand: a privileged load, verdict, errno and a
// log substring. Rejects outnumber accepts.

import (
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/helpers"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// callVerify verifies insns with maps by fd; mut adjusts the request.
func callVerify(t *testing.T, typ linux.BPFProgramType, ms []*testMap, mut func(*Request), insns []insn) verdict {
	t.Helper()
	req := &Request{Type: typ, Insns: insns, LogLevel: 1, LogSize: 1 << 16,
		MapByFD: func(fd int32) (maps.Map, error) {
			if fd < 0 || int(fd) >= len(ms) {
				return nil, linuxerr.EBADF
			}
			return ms[fd], nil
		}}
	if mut != nil {
		mut(req)
	}
	res, log, err := Verify(req)
	return verdict{res, string(log), err}
}

func hashMap(keySize, valueSize, entries, flags uint32) *testMap {
	return &testMap{maps.Spec{Type: linux.BPF_MAP_TYPE_HASH, KeySize: keySize, ValueSize: valueSize,
		MaxEntries: entries, Flags: flags}}
}

func ringbufMap() *testMap {
	return &testMap{maps.Spec{Type: linux.BPF_MAP_TYPE_RINGBUF, MaxEntries: 4096}}
}

func TestHelperMapLookup(t *testing.T) {
	const r10 = 10
	hash := []*testMap{hashMap(4, 8, 4, 0)}
	arr := []*testMap{testArray(8, 1, 0)}
	filter := linux.BPF_PROG_TYPE_SOCKET_FILTER
	lookup := func(pre ...any) []insn {
		return prog(pre, ldMap(1, 0), movReg(2, r10), addImm(2, -4), call(helpers.FuncMapLookupElem))
	}
	use := func(off int16) []insn {
		return prog(ldx(szDW, 1, 0, off), movImm(0, 0), exit())
	}

	// With the NULL check the value is readable.
	callVerify(t, filter, hash, nil, prog(lookup(stImm(szW, r10, -4, 0)), jImm(ebpf.OpJEQ, 0, 0, 1), use(0))).ok(t)
	// Without it, a value that may be NULL is no pointer.
	callVerify(t, filter, hash, nil, prog(lookup(stImm(szW, r10, -4, 0)), use(0))).
		eacces(t, "invalid mem access 'map_value_or_null'")
	// Beyond value_size.
	callVerify(t, filter, hash, nil, prog(lookup(stImm(szW, r10, -4, 0)), jImm(ebpf.OpJEQ, 0, 0, 1), use(4))).
		eacces(t, "invalid access to map value, value_size=8 off=4 size=8")
	// A privileged load may pass uninitialized stack as the key.
	callVerify(t, filter, hash, nil, prog(lookup(), jImm(ebpf.OpJEQ, 0, 0, 1), use(0))).ok(t)
	// The key must be inside the stack.
	callVerify(t, filter, hash, nil, prog(ldMap(1, 0), movReg(2, r10), addImm(2, 8), call(1), movImm(0, 0), exit())).
		eacces(t, "invalid read from stack")
	// The registers are scratched by the call, R0 is the result.
	callVerify(t, filter, hash, nil, prog(lookup(), movReg(0, 1), exit())).eacces(t, "R1 !read_ok")
	callVerify(t, filter, hash, nil, prog(lookup(), movReg(0, 5), exit())).eacces(t, "R5 !read_ok")
	// An argument register that was never written.
	callVerify(t, filter, hash, nil, prog(ldMap(1, 0), call(1), movImm(0, 0), exit())).eacces(t, "R2 !read_ok")
	// R1 is no map; neither is a null; the key is no scalar.
	callVerify(t, filter, hash, nil, prog(movReg(2, r10), addImm(2, -4), call(1), movImm(0, 0), exit())).
		eacces(t, "R1 type=ctx expected=map_ptr")
	callVerify(t, filter, hash, nil, prog(movImm(1, 0), movReg(2, r10), addImm(2, -4), call(1), movImm(0, 0), exit())).
		eacces(t, "Possibly NULL pointer passed to trusted R1")
	callVerify(t, filter, hash, nil, prog(ldMap(1, 0), movImm(2, 5), call(1), movImm(0, 0), exit())).
		eacces(t, "R2 type=scalar expected=")
	callVerify(t, filter, hash, nil, prog(ldMap(1, 0), movImm(2, 0), call(1), movImm(0, 0), exit())).
		eacces(t, "Possibly NULL pointer passed to trusted R2")
	// A context is memory for the type check, but not for the access.
	callVerify(t, filter, hash, nil, prog(ldMap(1, 0), movReg(2, 6), call(1), movImm(0, 0), exit())).
		eacces(t, "R6 !read_ok")
	callVerify(t, filter, hash, nil, prog(movReg(6, 1), ldMap(1, 0), movReg(2, 6), call(1), movImm(0, 0), exit())).
		eacces(t, "R2 type=ctx expected=fp")

	// An array lookup with a constant key below max_entries cannot fail
	// (can_elide_value_nullness).
	callVerify(t, filter, arr, nil, prog(lookup(stImm(szW, r10, -4, 0)), use(0))).ok(t)
	// ... a key that is not known, or not below max_entries, can.
	callVerify(t, filter, arr, nil, prog(lookup(stImm(szW, r10, -4, 5)), use(0))).
		eacces(t, "invalid mem access 'map_value_or_null'")
	callVerify(t, filter, arr, nil, prog(lookup(), use(0))).eacces(t, "invalid mem access 'map_value_or_null'")
	callVerify(t, filter, []*testMap{testArray(8, 1, linux.BPF_F_INNER_MAP)}, nil,
		prog(lookup(stImm(szW, r10, -4, 0)), use(0))).eacces(t, "invalid mem access 'map_value_or_null'")

	// The helper that is called is in the result.
	v := callVerify(t, filter, hash, nil, prog(lookup(stImm(szW, r10, -4, 0)), jImm(ebpf.OpJEQ, 0, 0, 1), use(0)))
	v.ok(t)
	if h := v.res.Code.Insns[len(v.res.Code.Insns)-9].Aux.Helper; h == nil || h.ID != helpers.FuncMapLookupElem {
		t.Errorf("Aux.Helper of the call = %+v", h)
	}
}

func TestHelperMapUpdate(t *testing.T) {
	const r10 = 10
	filter := linux.BPF_PROG_TYPE_SOCKET_FILTER
	hash := []*testMap{hashMap(4, 8, 4, 0)}
	update := func(valueOff int32, flagsReg ...any) []insn {
		return prog(stImm(szW, r10, -4, 0), stImm(szDW, r10, -16, 0), ldMap(1, 0),
			movReg(2, r10), addImm(2, -4), movReg(3, r10), addImm(3, valueOff), flagsReg,
			call(helpers.FuncMapUpdateElem), movImm(0, 0), exit())
	}
	callVerify(t, filter, hash, nil, update(-16, movImm(4, 0))).ok(t)
	// The value does not fit under the frame pointer.
	callVerify(t, filter, hash, nil, update(-4, movImm(4, 0))).eacces(t, "invalid read from stack")
	// The flags are an argument.
	callVerify(t, filter, hash, nil, update(-16)).eacces(t, "R4 !read_ok")
	// A pointer for the flags is fine for a privileged load (allow_ptr_leaks).
	callVerify(t, filter, hash, nil, update(-16, movReg(4, r10))).ok(t)
	// The map is read-only for the program.
	ro := []*testMap{hashMap(4, 8, 4, linux.BPF_F_RDONLY_PROG)}
	callVerify(t, filter, ro, nil, update(-16, movImm(4, 0))).eacces(t, "write into map forbidden")
	callVerify(t, filter, ro, nil, prog(stImm(szW, r10, -4, 0), ldMap(1, 0), movReg(2, r10), addImm(2, -4),
		call(helpers.FuncMapDeleteElem), movImm(0, 0), exit())).eacces(t, "write into map forbidden")
	// ... reading it is not, writing through a looked up value is.
	lookup := prog(stImm(szW, r10, -4, 0), ldMap(1, 0), movReg(2, r10), addImm(2, -4), call(1), jImm(ebpf.OpJEQ, 0, 0, 1))
	callVerify(t, filter, ro, nil, prog(lookup, ldx(szDW, 1, 0, 0), movImm(0, 0), exit())).ok(t)
	callVerify(t, filter, ro, nil, prog(lookup, stImm(szDW, 0, 0, 1), movImm(0, 0), exit())).
		eacces(t, "write into map forbidden")
	// The value is a map value: the other map's value pointer is memory too.
	two := []*testMap{hashMap(4, 8, 4, 0), hashMap(4, 8, 4, 0)}
	callVerify(t, filter, two, nil, prog(
		stImm(szW, r10, -4, 0), ldMap(1, 1), movReg(2, r10), addImm(2, -4), call(1), jImm(ebpf.OpJEQ, 0, 0, 5),
		movReg(3, 0), ldMap(1, 0), movReg(2, r10), addImm(2, -4), movImm(4, 0), call(2), movImm(0, 0), exit())).ok(t)
	// A value that is too small for the map.
	small := []*testMap{hashMap(4, 16, 4, 0)}
	callVerify(t, filter, small, nil, update(-16, movImm(4, 0))).eacces(t, "invalid read from stack")
}

func TestHelperUnknownAndGPL(t *testing.T) {
	filter := linux.BPF_PROG_TYPE_SOCKET_FILTER
	// tail_call and a number without a helper.
	callVerify(t, filter, nil, nil, prog(movImm(2, 0), call(12), movImm(0, 0), exit())).
		v(t, linuxerr.EINVAL)
	callVerify(t, filter, nil, nil, prog(call(9999), movImm(0, 0), exit())).v(t, linuxerr.EINVAL)
	// A helper of another program type: skb_pull_data needs tc.
	callVerify(t, filter, nil, nil, prog(call(helpers.FuncSkbPullData), movImm(0, 0), exit())).
		reject(t, linuxerr.EINVAL, "program of this type cannot use helper")
	callVerify(t, linux.BPF_PROG_TYPE_SCHED_CLS, nil, nil, prog(movImm(2, 0), call(helpers.FuncSkbPullData), movImm(0, 0), exit())).ok(t)
	// probe_read_str is for tracing and a GPL helper.
	probe := prog(movReg(1, 10), addImm(1, -16), movImm(2, 16), movImm(3, 0), call(helpers.FuncProbeReadStr), movImm(0, 0), exit())
	callVerify(t, linux.BPF_PROG_TYPE_KPROBE, nil, nil, probe).
		reject(t, linuxerr.EINVAL, "cannot call GPL-restricted function from non-GPL compatible program")
	callVerify(t, linux.BPF_PROG_TYPE_KPROBE, nil, func(r *Request) { r.GPL = true }, probe).ok(t)
	callVerify(t, filter, nil, func(r *Request) { r.GPL = true }, probe).v(t, linuxerr.EINVAL)
}

func TestHelperReturnRanges(t *testing.T) {
	const r10 = 10
	gpl := func(r *Request) { r.GPL = true }
	// probe_read_str returns [-MAX_ERRNO, size]: after a sign check the
	// result indexes the buffer.
	str := func(read int16) []insn {
		return prog(movReg(1, r10), addImm(1, -32), movImm(2, 16), movImm(3, 0), call(helpers.FuncProbeReadStr),
			jImm(ebpf.OpJSLT, 0, 0, 3), movReg(1, r10), aluXr(ebpf.OpADD, 1, 0), ldx(szB, 0, 1, read),
			movImm(0, 0), exit())
	}
	callVerify(t, linux.BPF_PROG_TYPE_KPROBE, nil, gpl, str(-17)).ok(t)
	callVerify(t, linux.BPF_PROG_TYPE_KPROBE, nil, gpl, str(-16)).eacces(t, "invalid read from stack")

	// get_smp_processor_id is below the number of CPUs.
	arr := []*testMap{testArray(4, 1, 0)}
	cpu := prog(stImm(szW, r10, -4, 0), ldMap(1, 0), movReg(2, r10), addImm(2, -4), call(1), movReg(6, 0),
		call(helpers.FuncGetSMPProcessorID), aluXr(ebpf.OpADD, 6, 0), ldx(szB, 0, 6, 0), exit())
	callVerify(t, linux.BPF_PROG_TYPE_SOCKET_FILTER, arr, func(r *Request) { r.NCPU = 4 }, cpu).ok(t)
	callVerify(t, linux.BPF_PROG_TYPE_SOCKET_FILTER, arr, func(r *Request) { r.NCPU = 5 }, cpu).
		eacces(t, "invalid access to map value")

	// The other integer results are unknown numbers.
	callVerify(t, linux.BPF_PROG_TYPE_SOCKET_FILTER, nil, nil, prog(call(helpers.FuncKtimeGetNS), exit())).ok(t)
	callVerify(t, linux.BPF_PROG_TYPE_SOCKET_FILTER, nil, nil,
		prog(call(helpers.FuncKtimeGetNS), movReg(1, 10), aluXr(ebpf.OpADD, 1, 0), stImm(szB, 1, -8, 0), exit())).
		eacces(t, "invalid unbounded variable-offset write to stack")
	// A void helper leaves R0 unset.
}

func TestHelperRingbuf(t *testing.T) {
	filter := linux.BPF_PROG_TYPE_SOCKET_FILTER
	rb := []*testMap{ringbufMap()}
	reserve := func(size int32) []insn {
		return prog(ldMap(1, 0), movImm(2, size), movImm(3, 0), call(helpers.FuncRingbufReserve))
	}
	submit := prog(movReg(1, 0), movImm(2, 0), call(helpers.FuncRingbufSubmit))
	// reserve, NULL check, write, submit.
	ok := prog(reserve(8), jImm(ebpf.OpJEQ, 0, 0, 5), stImm(szDW, 0, 0, 1), submit, movImm(0, 0), exit())
	callVerify(t, filter, rb, nil, ok).ok(t)
	callVerify(t, filter, rb, nil, prog(reserve(8), jImm(ebpf.OpJEQ, 0, 0, 5), stImm(szDW, 0, 0, 1), submit, exit())).
		eacces(t, "R0 !read_ok")
	// A write before the NULL check.
	callVerify(t, filter, rb, nil, prog(reserve(8), stImm(szDW, 0, 0, 1), movImm(0, 0), exit())).
		eacces(t, "invalid mem access 'ringbuf_mem_or_null'")
	// Out of the reservation.
	callVerify(t, filter, rb, nil, prog(reserve(8), jImm(ebpf.OpJEQ, 0, 0, 5), stImm(szDW, 0, 4, 1), submit, movImm(0, 0), exit())).
		eacces(t, "invalid access to memory, mem_size=8 off=4 size=8")
	// A reference that is never released.
	callVerify(t, filter, rb, nil, prog(reserve(8), jImm(ebpf.OpJEQ, 0, 0, 1), stImm(szDW, 0, 0, 1), movImm(0, 0), exit())).
		reject(t, linuxerr.EINVAL, "Unreleased reference id=")
	// The NULL branch has no reference to release.
	callVerify(t, filter, rb, nil, prog(reserve(8), jImm(ebpf.OpJNE, 0, 0, 3), movImm(0, 0), exit(),
		submit, movImm(0, 0), exit())).ok(t)
	// The size is a constant.
	callVerify(t, filter, rb, nil, prog(ldx(szW, 2, 1, 0), ldMap(1, 0), movImm(3, 0), call(helpers.FuncRingbufReserve),
		movImm(0, 0), exit())).reject(t, linuxerr.EINVAL, "R2 is not a const")
	// A copy of the pointer dies with the release.
	callVerify(t, filter, rb, nil, prog(reserve(8), movReg(6, 0), jImm(ebpf.OpJEQ, 0, 0, 5), submit,
		ldx(szB, 0, 6, 0), exit(), movImm(0, 0), exit())).eacces(t, "invalid mem access 'scalar'")
	// Releasing twice: the copy is a number then.
	callVerify(t, filter, rb, nil, prog(reserve(8), movReg(6, 0), jImm(ebpf.OpJEQ, 0, 0, 6), submit,
		movReg(1, 6), movImm(2, 0), call(helpers.FuncRingbufSubmit), movImm(0, 0), exit())).
		eacces(t, "R1 type=scalar expected=ringbuf_mem")
	// The pointer must point at the start of the record.
	callVerify(t, filter, rb, nil, prog(reserve(8), jImm(ebpf.OpJEQ, 0, 0, 5), addImm(0, 4), submit, movImm(0, 0), exit())).
		reject(t, linuxerr.EINVAL, "must have zero offset when passed to release func")
	// A map value is not a record, a NULL is not one either.
	hash := []*testMap{hashMap(4, 8, 4, 0)}
	callVerify(t, filter, hash, nil, prog(stImm(szW, 10, -4, 0), ldMap(1, 0), movReg(2, 10), addImm(2, -4), call(1),
		jImm(ebpf.OpJEQ, 0, 0, 4), movReg(1, 0), movImm(2, 0), call(helpers.FuncRingbufSubmit), movImm(0, 0), exit())).
		eacces(t, "R1 type=map_value expected=ringbuf_mem")
	callVerify(t, filter, rb, nil, prog(movImm(1, 0), movImm(2, 0), call(helpers.FuncRingbufSubmit), movImm(0, 0), exit())).
		eacces(t, "Possibly NULL pointer passed to trusted R1")
	// A record from a branch that was not released on the other path.
	callVerify(t, filter, rb, nil, prog(reserve(8), jImm(ebpf.OpJEQ, 0, 0, 5), ldx(szW, 2, 6, 0), submit,
		movImm(0, 0), exit())).eacces(t, "R6 !read_ok")

	// The ring buffer helpers take a ring buffer, and it takes only them.
	callVerify(t, filter, hash, nil, prog(reserve(8), movImm(0, 0), exit())).
		reject(t, linuxerr.EINVAL, "cannot pass map_type 1 into func bpf_ringbuf_reserve#131")
	callVerify(t, filter, rb, nil, prog(stImm(szW, 10, -4, 0), ldMap(1, 0), movReg(2, 10), addImm(2, -4), call(1),
		movImm(0, 0), exit())).eacces(t, "invalid zero-sized read")
}

func TestHelperPacket(t *testing.T) {
	tc := linux.BPF_PROG_TYPE_SCHED_CLS
	// r6 = ctx; r7 = data checked for 8 bytes; then the call. skb->data is
	// at 76 and data_end at 80.
	body := func(call ...any) []insn {
		return prog(movReg(6, 1), ldx(szW, 2, 6, 76), ldx(szW, 3, 6, 80), movReg(4, 2), addImm(4, 8),
			jmpX(ebpf.OpJGT, 4, 3, int16(len(prog(call...))+3)), movReg(7, 2), call,
			ldx(szB, 0, 7, 0), exit(), movImm(0, 0), exit())
	}
	pull := prog(movReg(1, 6), movImm(2, 0), call(helpers.FuncSkbPullData))
	csum := prog(movReg(1, 6), movImm(2, 0), call(helpers.FuncCsumUpdate))
	// Helpers that may move the data invalidate the packet pointers.
	callVerify(t, tc, nil, nil, body(pull)).eacces(t, "invalid mem access 'scalar'")
	callVerify(t, tc, nil, nil, body(csum)).ok(t)
	// The helper does not take packet memory (pkt_access) ...
	store := func(buf ...any) []insn {
		return prog(movReg(1, 6), movImm(2, 0), buf, movImm(4, 8), movImm(5, 0), call(helpers.FuncSkbStoreBytes))
	}
	callVerify(t, tc, nil, nil, body(store(movReg(3, 7)))).eacces(t, "function access to the packet is not allowed")
	callVerify(t, tc, nil, nil, body(prog(stImm(szDW, 10, -8, 0), store(movReg(3, 10), addImm(3, -8))))).
		eacces(t, "invalid mem access 'scalar'")
	// ... but the map lookup does.
	hash := []*testMap{hashMap(4, 8, 4, 0)}
	callVerify(t, tc, hash, nil, body(prog(ldMap(1, 0), movReg(2, 7), call(1)))).eacces(t, "invalid mem access 'scalar'")
	callVerify(t, tc, hash, nil, prog(movReg(6, 1), ldx(szW, 2, 6, 76), ldx(szW, 3, 6, 80), movReg(4, 2), addImm(4, 8),
		jmpX(ebpf.OpJGT, 4, 3, 5), ldMap(1, 0), call(1), movImm(0, 0), exit(), movImm(0, 0), exit())).
		eacces(t, "R2 !read_ok")
	callVerify(t, tc, hash, nil, prog(movReg(6, 1), ldx(szW, 2, 6, 76), ldx(szW, 3, 6, 80), movReg(4, 2), addImm(4, 8),
		jmpX(ebpf.OpJGT, 4, 3, 5+2-1), ldMap(1, 0), call(1), movImm(0, 0), exit(), movImm(0, 0), exit())).v(t, linuxerr.EACCES)
}

func TestHelperMemSize(t *testing.T) {
	const r10 = 10
	filter := linux.BPF_PROG_TYPE_SOCKET_FILTER
	// skb_load_bytes_relative(ctx, offset, buf, len, header): the length is
	// a number of bytes of buf.
	load := func(buf, size []insn) []insn {
		return prog(movReg(6, 1), buf, movImm(2, 0), size, movImm(5, 0), movReg(1, 6),
			call(helpers.FuncSkbLoadBytesRelative), movImm(0, 0), exit())
	}
	fp := func(off int32) []insn { return prog(movReg(3, r10), addImm(3, off)) }
	callVerify(t, filter, nil, nil, load(fp(-8), prog(movImm(4, 8)))).ok(t)
	callVerify(t, filter, nil, nil, load(fp(-8), prog(movImm(4, 0)))).eacces(t, "invalid zero-sized read")
	callVerify(t, filter, nil, nil, load(fp(-8), prog(movImm(4, 16)))).eacces(t, "invalid write to stack")
	callVerify(t, filter, nil, nil, load(fp(-8), prog(movImm(4, -1)))).eacces(t, "min value is negative")
	callVerify(t, filter, nil, nil, load(fp(-8), prog(ldx(szW, 4, 6, 0)))).eacces(t, "unbounded memory access")
	// A bounded size: [1, 7].
	callVerify(t, filter, nil, nil, load(fp(-8), prog(ldx(szW, 4, 6, 0), aluK(ebpf.OpAND, 4, 7), aluK(ebpf.OpOR, 4, 1)))).ok(t)
	// ... that includes zero.
	callVerify(t, filter, nil, nil, load(fp(-8), prog(ldx(szW, 4, 6, 0), aluK(ebpf.OpAND, 4, 7)))).
		eacces(t, "invalid zero-sized read")
	// ... or reaches over the frame pointer.
	callVerify(t, filter, nil, nil, load(fp(-8), prog(ldx(szW, 4, 6, 0), aluK(ebpf.OpAND, 4, 15), aluK(ebpf.OpOR, 4, 1)))).
		eacces(t, "invalid write to stack")
	// The buffer is no NULL and no scalar; the size no pointer.
	callVerify(t, filter, nil, nil, load(prog(movImm(3, 0)), prog(movImm(4, 8)))).
		eacces(t, "Possibly NULL pointer passed to trusted R3")
	callVerify(t, filter, nil, nil, load(prog(movImm(3, 7)), prog(movImm(4, 8)))).eacces(t, "R3 type=scalar expected=")
	callVerify(t, filter, nil, nil, load(fp(-8), prog(movReg(4, r10)))).eacces(t, "R4 type=fp expected=scalar")
	// The context takes no offset.
	callVerify(t, filter, nil, nil, prog(addImm(1, 4), movImm(2, 0), movReg(3, r10), addImm(3, -8), movImm(4, 8),
		movImm(5, 0), call(helpers.FuncSkbLoadBytesRelative), movImm(0, 0), exit())).
		eacces(t, "dereference of modified ctx ptr R1 off=4 disallowed")
	// A map value as the buffer: writable unless the map is read-only.
	m := []*testMap{hashMap(4, 8, 4, 0), hashMap(4, 8, 4, linux.BPF_F_RDONLY_PROG)}
	val := func(fd int32) []insn {
		return prog(movReg(6, 1), stImm(szW, r10, -4, 0), ldMap(1, fd), movReg(2, r10), addImm(2, -4), call(1),
			jImm(ebpf.OpJEQ, 0, 0, 7), movReg(3, 0), movImm(2, 0), movImm(4, 8), movImm(5, 0), movReg(1, 6),
			call(helpers.FuncSkbLoadBytesRelative), movImm(0, 0), exit())
	}
	callVerify(t, filter, m, nil, prog(val(0), movImm(0, 0), exit())).ok(t)
	callVerify(t, filter, m, nil, prog(val(1), movImm(0, 0), exit())).eacces(t, "write into map forbidden")
}

// TestHelperProtos checks the static rules of check_func_proto over every
// prototype helpers.Lookup can return (check_arg_pair_ok,
// check_mem_arg_rw_flag_ok, check_proto_release_reg, and the first argument
// of a helper that changes packet data).
func TestHelperProtos(t *testing.T) {
	seen := map[*helpers.Proto]bool{}
	types := []linux.BPFProgramType{linux.BPF_PROG_TYPE_SOCKET_FILTER, linux.BPF_PROG_TYPE_KPROBE,
		linux.BPF_PROG_TYPE_SCHED_CLS, linux.BPF_PROG_TYPE_SCHED_ACT, linux.BPF_PROG_TYPE_TRACEPOINT,
		linux.BPF_PROG_TYPE_XDP, linux.BPF_PROG_TYPE_CGROUP_SKB, linux.BPF_PROG_TYPE_CGROUP_SOCK,
		linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR, linux.BPF_PROG_TYPE_CGROUP_SOCKOPT}
	for id := int32(1); id < 300; id++ {
		for _, typ := range types {
			if p := helpers.Lookup(id, typ, 0); p != nil && !seen[p] {
				seen[p] = true
				checkProto(t, p)
			}
		}
	}
	if len(seen) < 25 {
		t.Errorf("only %d prototypes found", len(seen))
	}
}

func checkProto(t *testing.T, p *helpers.Proto) {
	t.Helper()
	releases := 0
	for i, a := range p.Args {
		if a == helpers.ArgUnused {
			for _, rest := range p.Args[i:] {
				if rest != helpers.ArgUnused {
					t.Errorf("%s: argument after an unused one", p.Name)
				}
			}
			break
		}
		if argIsRelease(a) {
			releases++
		}
		next := helpers.ArgUnused
		if i+1 < len(p.Args) {
			next = p.Args[i+1]
		}
		// A memory argument is followed by its size, and only it is.
		if argIsMem(a) != argIsMemSize(next) {
			t.Errorf("%s: arg %d and %d do not pair", p.Name, i+1, i+2)
		}
	}
	if releases > 1 {
		t.Errorf("%s: %d release arguments", p.Name, releases)
	}
	if p.ChangesPktData && p.Args[0] != helpers.ArgPtrToCtx {
		t.Errorf("%s: changes packet data but R1 is not the context", p.Name)
	}
}
