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

// Tests of register typing and the access rules (ADR 0080 stage 2b). Every
// expectation is derived from the a79543c1 source by hand: a privileged
// load (allow_ptr_leaks, allow_uninit_stack), verdict, errno and a log
// substring. Rejects outnumber accepts.

import (
	"runtime"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

const (
	szW  = ebpf.SizeW
	szH  = ebpf.SizeH
	szB  = ebpf.SizeB
	szDW = ebpf.SizeDW
)

func ldx(size, dst, src uint8, off int16) insn {
	return raw(ebpf.ClassLDX|ebpf.ModeMEM|size, dst, src, off, 0)
}
func stx(size, dst, src uint8, off int16) insn {
	return raw(ebpf.ClassSTX|ebpf.ModeMEM|size, dst, src, off, 0)
}
func stImm(size, dst uint8, off int16, imm int32) insn {
	return raw(ebpf.ClassST|ebpf.ModeMEM|size, dst, 0, off, imm)
}
func xadd(size, dst, src uint8, off int16) insn {
	return raw(ebpf.ClassSTX|ebpf.ModeATOMIC|size, dst, src, off, 0)
}
func ldMap(dst uint8, fd int32) []insn { return ldimm64(dst, ebpf.PseudoMapFD, uint64(uint32(fd))) }
func ldMapValue(dst uint8, fd int32, off uint32) []insn {
	return ldimm64(dst, ebpf.PseudoMapValue, uint64(off)<<32|uint64(uint32(fd)))
}
func aluXr(op uint8, dst, src uint8) insn { return aluX(op, dst, src) }

// testMap is a map with a spec and flags: the verifier looks at nothing else.
type testMap struct{ spec maps.Spec }

func (m *testMap) Spec() maps.Spec                              { return m.spec }
func (m *testMap) Flags() uint32                                { return m.spec.Flags }
func (m *testMap) ValueSizeUser() uint32                        { return m.spec.ValueSize }
func (m *testMap) Lookup(key, value []byte, flags uint64) error { return nil }
func (m *testMap) Update(key, value []byte, flags uint64) error { return nil }
func (m *testMap) Delete(key []byte) error                      { return nil }
func (m *testMap) NextKey(key, next []byte) error               { return nil }
func (m *testMap) MemoryUsage() uint64                          { return 0 }
func (m *testMap) Release()                                     {}

func testArray(valueSize, maxEntries, flags uint32) *testMap {
	return &testMap{maps.Spec{Type: linux.BPF_MAP_TYPE_ARRAY, KeySize: 4, ValueSize: valueSize,
		MaxEntries: maxEntries, Flags: flags}}
}

// verifyMaps verifies insns; the fd of a map load is the index into ms.
func verifyMaps(t *testing.T, typ linux.BPFProgramType, flags uint32, ms []*testMap, insns []insn) verdict {
	t.Helper()
	req := &Request{Type: typ, Insns: insns, ProgFlags: flags, LogLevel: 1, LogSize: 1 << 16,
		MapByFD: func(fd int32) (maps.Map, error) {
			if fd < 0 || int(fd) >= len(ms) {
				return nil, linuxerr.EBADF
			}
			return ms[fd], nil
		}}
	res, log, err := Verify(req)
	return verdict{res, string(log), err}
}

func (v verdict) ok(t *testing.T) {
	t.Helper()
	if v.err != nil {
		t.Fatalf("rejected: %v\nlog: %s", v.err, v.log)
	}
}

func (v verdict) eacces(t *testing.T, logHas string) {
	t.Helper()
	v.reject(t, linuxerr.EACCES, logHas)
}

func vtc(t *testing.T, insns []insn) verdict {
	t.Helper()
	return verify(t, linux.BPF_PROG_TYPE_SCHED_CLS, 0, insns)
}

func vxdp(t *testing.T, insns []insn) verdict {
	t.Helper()
	return verify(t, linux.BPF_PROG_TYPE_XDP, 0, insns)
}

func TestStackAccess(t *testing.T) {
	r10 := uint8(10)
	// A spill and a fill of a scalar, an immediate store (ST).
	vfilter(t, prog(stImm(szDW, r10, -8, 1), ldx(szDW, 0, r10, -8), exit())).ok(t)
	vfilter(t, prog(movImm(1, 7), stx(szW, r10, 1, -4), ldx(szW, 0, r10, -4), exit())).ok(t)
	// A privileged load reads uninitialized stack (allow_uninit_stack).
	vfilter(t, prog(ldx(szDW, 0, r10, -16), exit())).ok(t)
	vfilter(t, prog(ldx(szB, 0, r10, -1), exit())).ok(t)
	// Bounds: [-512, -1].
	vfilter(t, prog(stImm(szDW, r10, -512, 0), movImm(0, 0), exit())).ok(t)
	vfilter(t, prog(stImm(szDW, r10, -520, 0), movImm(0, 0), exit())).eacces(t, "invalid write to stack R10 off=-520 size=8")
	vfilter(t, prog(stImm(szDW, r10, 0, 0), movImm(0, 0), exit())).eacces(t, "invalid write to stack R10 off=0 size=8")
	vfilter(t, prog(stImm(szB, r10, 0, 0), movImm(0, 0), exit())).eacces(t, "invalid write to stack")
	vfilter(t, prog(ldx(szB, 0, r10, 0), exit())).eacces(t, "invalid read from stack R10 off=0 size=1")
	vfilter(t, prog(ldx(szDW, 0, r10, -520), exit())).eacces(t, "invalid read from stack")
	// Stack accesses are always aligned.
	vfilter(t, prog(stImm(szW, r10, -6, 0), movImm(0, 0), exit())).eacces(t, "misaligned stack access off")
	vfilter(t, prog(ldx(szDW, 0, r10, -12), exit())).eacces(t, "misaligned stack access off")
	// The frame pointer is read only.
	vfilter(t, prog(movImm(10, 0), movImm(0, 0), exit())).eacces(t, "frame pointer is read only")
}

func TestStackSpill(t *testing.T) {
	r10 := uint8(10)
	// A pointer survives a spill and a fill.
	vfilter(t, prog(movReg(1, 10), stx(szDW, r10, 1, -8), ldx(szDW, 2, r10, -8),
		stImm(szDW, 2, -16, 0), movImm(0, 0), exit())).ok(t)
	// A part of a spilled pointer is a number (allow_ptr_leaks): it is no pointer.
	vfilter(t, prog(movReg(1, 10), stx(szDW, r10, 1, -8), ldx(szW, 2, r10, -8),
		ldx(szB, 0, 2, 0), exit())).eacces(t, "invalid mem access 'scalar'")
	// An overwritten part of a spilled pointer destroys it.
	vfilter(t, prog(movReg(1, 10), stx(szDW, r10, 1, -8), stImm(szB, r10, -8, 0),
		ldx(szDW, 2, r10, -8), ldx(szB, 0, 2, 0), exit())).eacces(t, "invalid mem access 'scalar'")
	// A zero spill is a known zero: reading it back is a known zero.
	vfilter(t, prog(stImm(szDW, r10, -8, 0), ldx(szDW, 0, r10, -8), exit())).ok(t)
	// A ST of a byte keeps the other bytes of an earlier scalar misc.
	vfilter(t, prog(stImm(szDW, r10, -8, 5), stImm(szB, r10, -8, 1), ldx(szDW, 0, r10, -8), exit())).ok(t)
	// Reading a pointer as a scalar through a variable offset is a number.
	vfilter(t, prog(movReg(1, 10), stx(szDW, r10, 1, -8), ldx(szDW, 0, r10, -8), ldx(szB, 0, 0, 0), exit())).ok(t)
}

func TestStackVariableOffset(t *testing.T) {
	const r10 = 10
	idx := func(mask int32) []insn {
		// r2 = ctx->len & mask; r3 = fp + r2
		return prog(ldx(szW, 2, 1, 0), aluK(ebpf.OpAND, 2, mask), movReg(3, 10), aluXr(ebpf.OpADD, 3, 2))
	}
	// [0, 7] bytes above fp-16: a write stays in the stack.
	vfilter(t, prog(idx(7), stImm(szB, 3, -16, 0), movImm(0, 0), exit())).ok(t)
	// ... up to fp+3: out of the stack.
	vfilter(t, prog(idx(7), stImm(szB, 3, -4, 0), movImm(0, 0), exit())).v(t, linuxerr.EINVAL)
	// An unbounded offset.
	vfilter(t, prog(ldx(szW, 2, 1, 0), movReg(3, 10), aluXr(ebpf.OpADD, 3, 2), stImm(szB, 3, -16, 0),
		movImm(0, 0), exit())).eacces(t, "invalid unbounded variable-offset write to stack")
	// Reading a possibly uninitialized stack is fine for a privileged load, a
	// variable read gives a scalar.
	vfilter(t, prog(idx(7), stImm(szDW, r10, -16, 0), ldx(szB, 0, 3, -16), exit())).ok(t)
	// A variable offset read that goes out of the stack.
	vfilter(t, prog(idx(7), ldx(szB, 0, 3, 0), exit())).v(t, linuxerr.EINVAL)
}

func (v verdict) v(t *testing.T, want error) {
	t.Helper()
	v.reject(t, want, "")
}

func TestPointerArithmetic(t *testing.T) {
	// Subtraction from the stack pointer, and pointer from scalar.
	vfilter(t, prog(movReg(1, 10), aluK(ebpf.OpSUB, 1, 8), movImm(0, 0), exit())).eacces(t, "subtraction from stack pointer prohibited")
	vfilter(t, prog(movImm(1, 8), aluXr(ebpf.OpSUB, 1, 10), movImm(0, 0), exit())).eacces(t, "tried to subtract pointer from scalar")
	// Any other operation makes a number of a pointer, which is fine for a
	// privileged load, but then it is no pointer.
	vfilter(t, prog(movReg(1, 10), aluK(ebpf.OpAND, 1, -8), movImm(0, 0), exit())).ok(t)
	vfilter(t, prog(movReg(1, 10), aluK(ebpf.OpAND, 1, -8), stImm(szB, 1, 0, 0), movImm(0, 0), exit())).eacces(t, "invalid mem access 'scalar'")
	vfilter(t, prog(movReg(1, 10), aluK(ebpf.OpMUL, 1, 2), stImm(szB, 1, 0, 0), movImm(0, 0), exit())).eacces(t, "invalid mem access 'scalar'")
	vfilter(t, prog(movReg(1, 10), alu32K(ebpf.OpADD, 1, 8), stImm(szB, 1, 0, 0), movImm(0, 0), exit())).eacces(t, "invalid mem access 'scalar'")
	// Two pointers by any op: a number.
	vfilter(t, prog(movReg(1, 10), movReg(2, 10), aluXr(ebpf.OpADD, 1, 2), movImm(0, 0), exit())).ok(t)
	vfilter(t, prog(movReg(1, 10), movReg(2, 10), aluXr(ebpf.OpSUB, 1, 2), movReg(0, 1), exit())).ok(t)
	// pointer += constant stays a pointer; scalar += pointer too.
	vfilter(t, prog(movReg(1, 10), aluK(ebpf.OpADD, 1, -16), stImm(szDW, 1, 0, 0), movImm(0, 0), exit())).ok(t)
	vfilter(t, prog(movImm(1, -16), aluXr(ebpf.OpADD, 1, 10), stImm(szDW, 1, 0, 0), movImm(0, 0), exit())).ok(t)
	// ... but the stack ends at fp.
	vfilter(t, prog(movReg(1, 10), aluK(ebpf.OpADD, 1, 8), stImm(szDW, 1, 0, 0), movImm(0, 0), exit())).eacces(t, "invalid write to stack")
	// A far offset.
	vfilter(t, prog(movReg(1, 10), aluK(ebpf.OpADD, 1, 1<<29), movImm(0, 0), exit())).v(t, linuxerr.EINVAL)
	// Context pointers: the loads use the original pointer only.
	vfilter(t, prog(aluK(ebpf.OpADD, 1, 4), ldx(szW, 0, 1, 0), exit())).eacces(t, "dereference of modified ctx ptr R1 off=4 disallowed")
	// A map pointer takes only +0.
	m := []*testMap{testArray(8, 1, 0)}
	verifyMaps(t, linux.BPF_PROG_TYPE_SOCKET_FILTER, 0, m, prog(ldMap(1, 0), aluK(ebpf.OpADD, 1, 0), movImm(0, 0), exit())).ok(t)
	verifyMaps(t, linux.BPF_PROG_TYPE_SOCKET_FILTER, 0, m, prog(ldMap(1, 0), aluK(ebpf.OpADD, 1, 8), movImm(0, 0), exit())).eacces(t, "pointer arithmetic on map_ptr prohibited")
	verifyMaps(t, linux.BPF_PROG_TYPE_SOCKET_FILTER, 0, m, prog(ldMap(1, 0), ldx(szDW, 0, 1, 0), exit())).eacces(t, "invalid mem access 'map_ptr'")
}

func TestContextAccess(t *testing.T) {
	// __sk_buff.len: a read of 4 bytes at 0.
	v := vfilter(t, prog(ldx(szW, 0, 1, 0), exit()))
	v.ok(t)
	if f := v.res.Code.Insns[0].Aux.CtxField; f == 0 {
		t.Errorf("CtxField not recorded")
	}
	// Narrow reads, a write to a read-only field, beyond the struct.
	vfilter(t, prog(ldx(szB, 0, 1, 0), exit())).ok(t)
	vfilter(t, prog(stImm(szW, 1, 0, 0), movImm(0, 0), exit())).eacces(t, "invalid bpf_context access off=0 size=4")
	vfilter(t, prog(ldx(szW, 0, 1, 1000), exit())).eacces(t, "invalid bpf_context access off=1000 size=4")
	vfilter(t, prog(ldx(szW, 0, 1, -4), exit())).eacces(t, "invalid bpf_context access")
	// The context register is read-only data: a store through a copy too.
	vfilter(t, prog(movReg(2, 1), stImm(szW, 2, 0, 0), movImm(0, 0), exit())).eacces(t, "invalid bpf_context access")
	// A scalar is no context.
	vfilter(t, prog(movImm(1, 0), ldx(szW, 0, 1, 0), exit())).eacces(t, "invalid mem access 'scalar'")
	// The same insn with a context pointer on one path and the stack on
	// the other (save_aux_ptr_type).
	v = vfilter(t, prog(ldx(szW, 2, 1, 0), movReg(3, 1), jImm(ebpf.OpJEQ, 2, 0, 1), movReg(3, 10),
		ldx(szW, 0, 3, -8), exit()))
	v.v(t, linuxerr.EINVAL)
	// The census uprobe: a load at pt_regs + 248 is outside of pt_regs (amd64).
	if runtime.GOARCH == "amd64" {
		verify(t, linux.BPF_PROG_TYPE_KPROBE, 0, prog(ldx(szDW, 0, 1, 248), movImm(0, 0), exit())).eacces(t, "invalid bpf_context access off=248 size=8")
		verify(t, linux.BPF_PROG_TYPE_KPROBE, 0, prog(ldx(szDW, 2, 1, 8), movImm(0, 0), exit())).ok(t)
		// A kprobe context takes a fixed non-zero offset on the pointer.
		verify(t, linux.BPF_PROG_TYPE_KPROBE, 0, prog(aluK(ebpf.OpADD, 1, 8), ldx(szDW, 2, 1, 0), movImm(0, 0), exit())).ok(t)
		verify(t, linux.BPF_PROG_TYPE_KPROBE, 0, prog(ldx(szDW, 0, 1, 0), exit())).ok(t)
	}
}

func TestSocketPointer(t *testing.T) {
	const skOff = 168 // __sk_buff.sk
	// sk may be NULL.
	vfilter(t, prog(ldx(szDW, 2, 1, skOff), ldx(szW, 0, 2, 4), exit())).eacces(t, "invalid mem access 'sock_common_or_null'")
	// After the NULL check, family (offset 4) can be read, not written.
	vfilter(t, prog(ldx(szDW, 2, 1, skOff), movImm(0, 0), jImm(ebpf.OpJEQ, 2, 0, 1), ldx(szW, 0, 2, 4), exit())).ok(t)
	vfilter(t, prog(ldx(szDW, 2, 1, skOff), movImm(0, 0), jImm(ebpf.OpJNE, 2, 0, 1), exit(), ldx(szW, 0, 2, 4), exit())).ok(t)
	vfilter(t, prog(ldx(szDW, 2, 1, skOff), movImm(0, 0), jImm(ebpf.OpJEQ, 2, 0, 1), stImm(szW, 2, 4, 0), exit())).eacces(t, "cannot write into sock_common")
	// A copy of the pointer is checked too (same id); the NULL branch has a scalar.
	vfilter(t, prog(ldx(szDW, 2, 1, skOff), movReg(3, 2), movImm(0, 0), jImm(ebpf.OpJEQ, 2, 0, 1), ldx(szW, 0, 3, 4), exit())).ok(t)
	vfilter(t, prog(ldx(szDW, 2, 1, skOff), movImm(0, 0), jImm(ebpf.OpJNE, 2, 0, 1), ldx(szW, 0, 2, 4), exit())).eacces(t, "invalid mem access 'scalar'")
	// Arithmetic on a nullable pointer, and on a socket.
	vfilter(t, prog(ldx(szDW, 2, 1, skOff), aluK(ebpf.OpADD, 2, 4), movImm(0, 0), exit())).eacces(t, "null-check it first")
	vfilter(t, prog(ldx(szDW, 2, 1, skOff), movImm(0, 0), jImm(ebpf.OpJEQ, 2, 0, 1), aluK(ebpf.OpADD, 2, 4), exit())).eacces(t, "pointer arithmetic on sock_common prohibited")
	// A field outside of sock_common.
	vfilter(t, prog(ldx(szDW, 2, 1, skOff), movImm(0, 0), jImm(ebpf.OpJEQ, 2, 0, 1), ldx(szW, 0, 2, 8), exit())).eacces(t, "invalid sock_common access off=8 size=4")
}

func TestPacketAccess(t *testing.T) {
	// r2 = data, r3 = data_end, r4 = r2 + n; if r4 > r3 goto out
	chk := func(n int32, tail ...any) []insn {
		return prog(ldx(szW, 2, 1, 0), ldx(szW, 3, 1, 4), movReg(4, 2), aluK(ebpf.OpADD, 4, n),
			jmpX(ebpf.OpJGT, 4, 3, int16(len(prog(tail...)))), prog(tail...), movImm(0, 0), exit())
	}
	// Without a check, with a check.
	vxdp(t, prog(ldx(szW, 2, 1, 0), ldx(szB, 0, 2, 0), exit())).eacces(t, "invalid access to packet, off=0 size=1")
	vxdp(t, chk(8, ldx(szB, 0, 2, 7))).ok(t)
	vxdp(t, chk(8, ldx(szB, 0, 2, 8))).eacces(t, "invalid access to packet, off=8 size=1")
	vxdp(t, chk(8, ldx(szDW, 0, 2, 1))).eacces(t, "invalid access to packet, off=1 size=8")
	vxdp(t, chk(8, ldx(szDW, 0, 2, 0))).ok(t)
	vxdp(t, chk(8, ldx(szB, 0, 2, -1))).eacces(t, "min value is negative")
	// Writes in XDP.
	vxdp(t, chk(8, stImm(szDW, 2, 0, 0))).ok(t)
	// pkt_end is no memory.
	vxdp(t, prog(ldx(szW, 3, 1, 4), ldx(szB, 0, 3, 0), exit())).eacces(t, "invalid mem access 'pkt_end'")
	// The range does not leak into the jump target.
	vxdp(t, prog(ldx(szW, 2, 1, 0), ldx(szW, 3, 1, 4), movReg(4, 2), aluK(ebpf.OpADD, 4, 8),
		jmpX(ebpf.OpJGT, 4, 3, 1), exit(), ldx(szB, 0, 2, 0), exit())).eacces(t, "invalid access to packet")
	// The other forms of the comparison: pkt_end >= pkt', pkt' < pkt_end, ...
	vxdp(t, prog(ldx(szW, 2, 1, 0), ldx(szW, 3, 1, 4), movReg(4, 2), aluK(ebpf.OpADD, 4, 8),
		jmpX(ebpf.OpJGE, 3, 4, 1), exit(), ldx(szB, 0, 2, 7), exit())).ok(t)
	vxdp(t, prog(ldx(szW, 2, 1, 0), ldx(szW, 3, 1, 4), movReg(4, 2), aluK(ebpf.OpADD, 4, 8),
		jmpX(ebpf.OpJLT, 4, 3, 1), exit(), ldx(szB, 0, 2, 7), exit())).eacces(t, "invalid access to packet")
	vxdp(t, prog(ldx(szW, 2, 1, 0), ldx(szW, 3, 1, 4), movReg(4, 2), aluK(ebpf.OpADD, 4, 8),
		jmpX(ebpf.OpJLE, 4, 3, 1), exit(), ldx(szB, 0, 2, 7), exit())).eacces(t, "invalid access to packet")
	vxdp(t, prog(ldx(szW, 2, 1, 0), ldx(szW, 3, 1, 4), movReg(4, 2), aluK(ebpf.OpADD, 4, 8),
		jmpX(ebpf.OpJLE, 4, 3, 2), movImm(0, 0), exit(), ldx(szB, 0, 2, 7), exit())).ok(t)
	vxdp(t, prog(ldx(szW, 2, 1, 0), ldx(szW, 3, 1, 4), movReg(4, 2), aluK(ebpf.OpADD, 4, 8),
		jmpX(ebpf.OpJLT, 4, 3, 2), movImm(0, 0), exit(), ldx(szB, 0, 2, 6), exit())).ok(t)
	// A strict "<" proves one byte less.
	vxdp(t, prog(ldx(szW, 2, 1, 0), ldx(szW, 3, 1, 4), movReg(4, 2), aluK(ebpf.OpADD, 4, 8),
		jmpX(ebpf.OpJLT, 4, 3, 2), movImm(0, 0), exit(), ldx(szB, 0, 2, 7), exit())).eacces(t, "invalid access to packet")
	// Variable offsets: a bounded one before the check is part of the range.
	vxdp(t, prog(ldx(szW, 2, 1, 0), ldx(szW, 3, 1, 4), ldx(szW, 5, 2, 0), aluK(ebpf.OpAND, 5, 15),
		movReg(4, 2), aluXr(ebpf.OpADD, 4, 5), aluK(ebpf.OpADD, 4, 1),
		jmpX(ebpf.OpJGT, 4, 3, 1), ldx(szB, 0, 4, -1), movImm(0, 0), exit())).v(t, linuxerr.EACCES)
	// Moving the pointer: r2 += 4 keeps the checked bytes of the pointer it came from.
	vxdp(t, chk(8, aluK(ebpf.OpADD, 2, 4), ldx(szW, 0, 2, 0))).ok(t)
	vxdp(t, chk(8, aluK(ebpf.OpADD, 2, 4), ldx(szW, 0, 2, 1))).eacces(t, "invalid access to packet")
	// Pointer minus pointer is a number.
	vxdp(t, prog(ldx(szW, 2, 1, 0), ldx(szW, 3, 1, 4), aluXr(ebpf.OpSUB, 3, 2), movReg(0, 3), exit())).ok(t)
	// An unaligned packet access in strict mode (NET_IP_ALIGN of 2).
	strict := func(off int16) verdict {
		return verifyMaps(t, linux.BPF_PROG_TYPE_XDP, 1, nil, chk(8, ldx(szW, 0, 2, off)))
	}
	strict(2).ok(t)
	strict(0).eacces(t, "misaligned packet access")
	// Packet access by a program type that has no direct access.
	v := vfilter(t, prog(ldx(szW, 0, 1, 76), exit()))
	v.eacces(t, "invalid bpf_context access off=76")
	// The program type decides what a program may write.
	cg := func(insns []insn) verdict {
		return verify(t, linux.BPF_PROG_TYPE_CGROUP_SKB, linux.BPF_CGROUP_INET_INGRESS, insns)
	}
	cgchk := func(tail ...any) []insn {
		return prog(ldx(szW, 2, 1, 76), ldx(szW, 3, 1, 80), movReg(4, 2), aluK(ebpf.OpADD, 4, 8),
			jmpX(ebpf.OpJGT, 4, 3, int16(len(prog(tail...)))), prog(tail...), movImm(0, 0), exit())
	}
	cg(cgchk(ldx(szB, 0, 2, 0))).ok(t)
	cg(cgchk(stImm(szB, 2, 0, 0))).eacces(t, "cannot write into packet")
	r := vtc(t, chk0(ldx(szB, 0, 2, 0)))
	r.ok(t)
	if !r.res.Code.DirectPacketAccess || r.res.Code.PacketWrite {
		t.Errorf("DirectPacketAccess %v PacketWrite %v", r.res.Code.DirectPacketAccess, r.res.Code.PacketWrite)
	}
	r = vtc(t, chk0(stImm(szB, 2, 0, 0)))
	r.ok(t)
	if !r.res.Code.PacketWrite {
		t.Errorf("PacketWrite not set")
	}
}

// chk0 is a data/data_end range check of 8 bytes for the sk_buff.
func chk0(tail ...any) []insn {
	return prog(ldx(szW, 2, 1, 76), ldx(szW, 3, 1, 80), movReg(4, 2), aluK(ebpf.OpADD, 4, 8),
		jmpX(ebpf.OpJGT, 4, 3, int16(len(prog(tail...)))), prog(tail...), movImm(0, 0), exit())
}

func TestMapValueAccess(t *testing.T) {
	ms := func(ms ...*testMap) []*testMap { return ms }
	f := func(m []*testMap, insns []insn) verdict {
		return verifyMaps(t, linux.BPF_PROG_TYPE_SOCKET_FILTER, 0, m, insns)
	}
	a16 := ms(testArray(16, 1, 0))
	// A direct map value, offsets and bounds.
	f(a16, prog(ldMapValue(1, 0, 0), ldx(szDW, 0, 1, 8), exit())).ok(t)
	f(a16, prog(ldMapValue(1, 0, 8), ldx(szDW, 0, 1, 0), exit())).ok(t)
	f(a16, prog(ldMapValue(1, 0, 8), ldx(szDW, 0, 1, 8), exit())).eacces(t, "invalid access to map value, value_size=16 off=16 size=8")
	f(a16, prog(ldMapValue(1, 0, 0), ldx(szDW, 0, 1, -8), exit())).eacces(t, "min value is negative")
	f(a16, prog(ldMapValue(1, 0, 0), stImm(szW, 1, 12, 0), movImm(0, 0), exit())).ok(t)
	f(a16, prog(ldMapValue(1, 0, 0), stImm(szW, 1, 13, 0), movImm(0, 0), exit())).eacces(t, "invalid access to map value")
	// A map value reached through map_value + 16 is outside already.
	f(a16, prog(ldMapValue(1, 0, 0), aluK(ebpf.OpADD, 1, 16), ldx(szB, 0, 1, 0), exit())).eacces(t, "invalid access to map value")
	// A map value read is a number.
	f(a16, prog(ldMapValue(1, 0, 0), ldx(szDW, 2, 1, 0), ldx(szB, 0, 2, 0), exit())).eacces(t, "invalid mem access 'scalar'")
	// Variable offsets: ctx->len & mask, added to the value pointer.
	idx := func(mask int32, sub int32) []insn {
		return prog(ldx(szW, 2, 1, 0), aluK(ebpf.OpAND, 2, mask), aluK(ebpf.OpSUB, 2, sub),
			ldMapValue(1, 0, 0), aluXr(ebpf.OpADD, 1, 2))
	}
	f(a16, prog(idx(15, 0), ldx(szB, 0, 1, 0), exit())).ok(t)
	f(a16, prog(idx(15, 0), ldx(szB, 0, 1, 1), exit())).eacces(t, "R1 max value is outside of the allowed memory range")
	f(a16, prog(idx(31, 0), ldx(szB, 0, 1, 0), exit())).eacces(t, "R1 max value is outside of the allowed memory range")
	f(a16, prog(idx(15, 8), ldx(szB, 0, 1, 8), exit())).eacces(t, "R1 min value is negative")
	// An unbounded offset.
	f(a16, prog(ldx(szW, 2, 1, 0), ldMapValue(1, 0, 0), aluXr(ebpf.OpADD, 1, 2), ldx(szB, 0, 1, 0), exit())).eacces(t, "unbounded memory access")
	// scalar += map value.
	f(a16, prog(ldx(szW, 2, 1, 0), aluK(ebpf.OpAND, 2, 7), ldMapValue(1, 0, 0), aluXr(ebpf.OpADD, 2, 1),
		ldx(szB, 0, 2, 8), exit())).ok(t)
	// Read-only and write-only maps.
	ro := ms(testArray(16, 1, linux.BPF_F_RDONLY_PROG))
	f(ro, prog(ldMapValue(1, 0, 0), ldx(szDW, 0, 1, 0), exit())).ok(t)
	f(ro, prog(ldMapValue(1, 0, 0), stImm(szDW, 1, 0, 0), movImm(0, 0), exit())).eacces(t, "write into map forbidden")
	wo := ms(testArray(16, 1, linux.BPF_F_WRONLY_PROG))
	f(wo, prog(ldMapValue(1, 0, 0), ldx(szDW, 0, 1, 0), exit())).eacces(t, "read from map forbidden")
	f(wo, prog(ldMapValue(1, 0, 0), stImm(szDW, 1, 0, 0), movImm(0, 0), exit())).ok(t)
	// Atomic add: a map value and the stack, not the context.
	f(a16, prog(ldMapValue(1, 0, 0), movImm(2, 1), xadd(szDW, 1, 2, 8), movImm(0, 0), exit())).ok(t)
	f(a16, prog(ldMapValue(1, 0, 0), movImm(2, 1), xadd(szW, 1, 2, 12), movImm(0, 0), exit())).ok(t)
	f(a16, prog(ldMapValue(1, 0, 0), movImm(2, 1), xadd(szW, 1, 2, 13), movImm(0, 0), exit())).eacces(t, "")
	f(a16, prog(ldMapValue(1, 0, 0), movImm(2, 1), xadd(szW, 1, 2, 2), movImm(0, 0), exit())).eacces(t, "")
	f(ro, prog(ldMapValue(1, 0, 0), movImm(2, 1), xadd(szDW, 1, 2, 0), movImm(0, 0), exit())).eacces(t, "write into map forbidden")
	f(a16, prog(movImm(2, 1), stImm(szDW, 10, -8, 0), xadd(szDW, 10, 2, -8), movImm(0, 0), exit())).ok(t)
	f(a16, prog(movImm(2, 1), xadd(szW, 1, 2, 0), movImm(0, 0), exit())).eacces(t, "BPF_ATOMIC stores into R1 ctx is not allowed")
	// A map fd that is not open is rejected by the resolver.
	f(nil, prog(ldMap(1, 0), movImm(0, 0), exit())).v(t, linuxerr.EBADF)
	// The map pointer compared with a scalar, a map value with NULL.
	f(a16, prog(ldMapValue(1, 0, 0), jImm(ebpf.OpJEQ, 1, 0, 1), ldx(szB, 0, 1, 0), exit())).ok(t)
}

func TestLdAbs(t *testing.T) {
	ld := raw(ebpf.ClassLD|ebpf.ModeABS|ebpf.SizeW, 0, 0, 0, 0)
	// The skb is R6; R1 to R5 are scratched, R0 has the value.
	vfilter(t, prog(movReg(6, 1), ld, exit())).ok(t)
	vfilter(t, prog(movReg(6, 1), ld, movReg(0, 1), exit())).eacces(t, "R1 !read_ok")
	vfilter(t, prog(movReg(6, 1), ld, movReg(0, 6), exit())).ok(t)
	// R6 must be the context, unmodified.
	vfilter(t, prog(movImm(6, 0), ld, exit())).v(t, linuxerr.EINVAL)
	vfilter(t, prog(movReg(6, 1), aluK(ebpf.OpADD, 6, 4), ld, exit())).eacces(t, "dereference of modified ctx ptr R6")
	// Not for this program type.
	verify(t, linux.BPF_PROG_TYPE_XDP, 0, prog(movReg(6, 1), ld, exit())).v(t, linuxerr.EINVAL)
	// LD_IND reads the register, which must be a number.
	ind := raw(ebpf.ClassLD|ebpf.ModeIND|ebpf.SizeW, 0, 2, 0, 0)
	vfilter(t, prog(movReg(6, 1), movImm(2, 4), ind, exit())).ok(t)
	vfilter(t, prog(movReg(6, 1), ind, exit())).eacces(t, "R2 !read_ok")
	// The hidden edge: a failed load returns, R0 must have a value at exit.
	vfilter(t, prog(movReg(6, 1), ld, movImm(0, 0), exit())).ok(t)
}

func TestPointerComparison(t *testing.T) {
	// Two pointers to one object: the order of their offsets is known.
	vfilter(t, prog(movReg(1, 10), movReg(2, 10), aluK(ebpf.OpADD, 2, -8), movImm(0, 0),
		jmpX(ebpf.OpJGT, 2, 1, 1), movReg(0, 9), exit())).ok(t)
	// A stack pointer is not NULL.
	vfilter(t, prog(movReg(1, 10), movImm(0, 0), jImm(ebpf.OpJEQ, 1, 0, 1), exit(), movReg(0, 9), exit())).ok(t)
	// A pointer against a scalar that is not zero: unknown.
	vfilter(t, prog(movReg(1, 10), movImm(0, 0), jImm(ebpf.OpJEQ, 1, 5, 1), exit(), movImm(0, 0), exit())).ok(t)
}
