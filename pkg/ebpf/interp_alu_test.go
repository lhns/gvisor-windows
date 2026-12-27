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

package ebpf

import (
	"fmt"
	"testing"
)

// Semantics of ___bpf_prog_run (kernel/bpf/core.c, Linux a79543c1) with the
// division fixups of do_misc_fixups: x/0 = 0, x%0 = x (zero-extended for
// 32-bit), shift counts masked to the width, 32-bit results zero-extended.

const (
	maxU64 = ^uint64(0)
	minS64 = uint64(1) << 63
)

type aluCase struct {
	op   uint8
	is64 bool
	a, b uint64
	want uint64
}

var aluCases = []aluCase{
	{OpADD, true, 1, 2, 3},
	{OpADD, true, maxU64, 1, 0},
	{OpADD, true, minS64, minS64, 0},
	{OpADD, false, 0xffffffff, 1, 0},
	{OpADD, false, 0xffffffffffffffff, 1, 0},
	{OpADD, false, 0x100000001, 0x200000002, 3},
	{OpSUB, true, 0, 1, maxU64},
	{OpSUB, true, 5, 7, maxU64 - 1},
	{OpSUB, false, 0, 1, 0xffffffff},
	{OpSUB, false, 0x100000000, 1, 0xffffffff},
	{OpMUL, true, 3, 5, 15},
	{OpMUL, true, minS64, 2, 0},
	{OpMUL, true, 0xffffffff, 0xffffffff, 0xfffffffe00000001},
	{OpMUL, false, 0x10000, 0x10000, 0},
	{OpMUL, false, 0xffffffff, 0xffffffff, 1},
	{OpMUL, false, 0x100000003, 5, 15},
	{OpDIV, true, 10, 3, 3},
	{OpDIV, true, maxU64, 2, maxU64 / 2},
	{OpDIV, true, 10, 0, 0},
	{OpDIV, true, minS64, maxU64, 0},
	{OpDIV, false, 10, 3, 3},
	{OpDIV, false, 0x10000000a, 3, 3},
	{OpDIV, false, 10, 0, 0},
	{OpDIV, false, 0xffffffff, 0x100000001, 0xffffffff},
	{OpMOD, true, 10, 3, 1},
	{OpMOD, true, maxU64, 10, maxU64 % 10},
	{OpMOD, true, 10, 0, 10},
	{OpMOD, true, maxU64, 0, maxU64},
	{OpMOD, false, 10, 3, 1},
	{OpMOD, false, 0x10000000a, 4, 2},
	{OpMOD, false, 0x100000005, 0, 5},
	{OpMOD, false, 7, 0, 7},
	{OpOR, true, 0xf0, 0x0f, 0xff},
	{OpOR, true, minS64, 1, minS64 | 1},
	{OpOR, false, 0xf00000000, 1, 1},
	{OpAND, true, 0xff, 0x0f, 0x0f},
	{OpAND, true, maxU64, minS64, minS64},
	{OpAND, false, maxU64, maxU64, 0xffffffff},
	{OpXOR, true, 0xff, 0x0f, 0xf0},
	{OpXOR, true, maxU64, maxU64, 0},
	{OpXOR, false, maxU64, 0, 0xffffffff},
	{OpLSH, true, 1, 63, minS64},
	{OpLSH, true, 1, 64, 1},
	{OpLSH, true, 1, 65, 2},
	{OpLSH, true, maxU64, 1, maxU64 - 1},
	{OpLSH, false, 1, 31, 0x80000000},
	{OpLSH, false, 1, 32, 1},
	{OpLSH, false, 3, 33, 6},
	{OpLSH, false, 0xffffffff, 4, 0xfffffff0},
	{OpRSH, true, maxU64, 63, 1},
	{OpRSH, true, maxU64, 64, maxU64},
	{OpRSH, true, minS64, 1, 1 << 62},
	{OpRSH, false, 0x80000000, 31, 1},
	{OpRSH, false, 0x80000000, 32, 0x80000000},
	{OpRSH, false, 0xffffffffffffffff, 4, 0x0fffffff},
	{OpARSH, true, minS64, 63, maxU64},
	{OpARSH, true, minS64, 64, minS64},
	{OpARSH, true, minS64 | 0xff00, 4, 0xf800000000000ff0},
	{OpARSH, true, 0x7fffffffffffffff, 62, 1},
	{OpARSH, false, 0x80000000, 31, 0xffffffff},
	{OpARSH, false, 0x80000000, 32, 0x80000000},
	{OpARSH, false, 0x80000000, 4, 0xf8000000},
	{OpARSH, false, 0x7fffffff, 30, 1},
	{OpMOV, true, 7, 9, 9},
	{OpMOV, true, 7, maxU64, maxU64},
	{OpMOV, false, 7, maxU64, 0xffffffff},
	{OpMOV, false, 7, 0x100000009, 9},
}

// aluProg is "r0 = a; r1 = b; r0 op= r1; exit" (or the K form with imm).
func aluXProg(c aluCase) *Code {
	op := c.op
	mkop := alu32r
	if c.is64 {
		mkop = alu64r
	}
	return prog(ldimm64(0, c.a), ldimm64(1, c.b), mkop(op, 0, 1), exit())
}

// kForm returns the immediate that makes the K form operate on b as the X
// form does, if there is one.
func kImm(c aluCase) (int32, bool) {
	if c.is64 {
		if int64(int32(c.b)) == int64(c.b) {
			return int32(c.b), true
		}
		return 0, false
	}
	return int32(uint32(c.b)), true
}

func TestALUSemantics(t *testing.T) {
	for _, c := range aluCases {
		w := "alu32"
		if c.is64 {
			w = "alu64"
		}
		name := fmt.Sprintf("%s op=%#x a=%#x b=%#x", w, c.op, c.a, c.b)
		wantRet(t, name+" X", aluXProg(c), nil, c.want)
		if imm, ok := kImm(c); ok {
			mkop := alu32i
			if c.is64 {
				mkop = alu64i
			}
			// MOV K never reads dst, so a is irrelevant there too.
			wantRet(t, name+" K", prog(ldimm64(0, c.a), mkop(c.op, 0, imm), exit()), nil, c.want)
		}
	}
}

func TestALUImmediatesAreSignExtended(t *testing.T) {
	for _, c := range []struct {
		name string
		code *Code
		want uint64
	}{
		{"mov64 -1", prog(mov64i(0, -1), exit()), maxU64},
		{"mov32 -1", prog(mov32i(0, -1), exit()), 0xffffffff},
		{"add64 -1", prog(mov64i(0, 5), alu64i(OpADD, 0, -1), exit()), 4},
		{"and64 -1 keeps the high bits", prog(ldimm64(0, 0xabcd00000000ffff), alu64i(OpAND, 0, -1), exit()), 0xabcd00000000ffff},
		{"and32 -1 drops them", prog(ldimm64(0, 0xabcd00000000ffff), alu32i(OpAND, 0, -1), exit()), 0xffff},
		{"or64 -2", prog(mov64i(0, 1), alu64i(OpOR, 0, -2), exit()), maxU64},
		{"mul64 -1", prog(mov64i(0, 3), alu64i(OpMUL, 0, -1), exit()), maxU64 - 2},
		{"div64 by -1 is unsigned", prog(mov64i(0, 10), alu64i(OpDIV, 0, -1), exit()), 0},
		{"div32 by -1 is unsigned", prog(mov64i(0, 10), alu32i(OpDIV, 0, -1), exit()), 0},
		{"mod32 by -1", prog(mov64i(0, 10), alu32i(OpMOD, 0, -1), exit()), 10},
		{"lsh64 k", prog(mov64i(0, 1), alu64i(OpLSH, 0, 40), exit()), 1 << 40},
		{"arsh64 k", prog(ldimm64(0, minS64), alu64i(OpARSH, 0, 60), exit()), 0xfffffffffffffff8},
		{"arsh32 k", prog(mov32i(0, -16), alu32i(OpARSH, 0, 2), exit()), 0xfffffffc},
	} {
		wantRet(t, c.name, c.code, nil, c.want)
	}
}

func TestALUNeg(t *testing.T) {
	for _, c := range []struct {
		name string
		code *Code
		want uint64
	}{
		{"neg64 1", prog(mov64i(0, 1), neg64(0), exit()), maxU64},
		{"neg64 0", prog(mov64i(0, 0), neg64(0), exit()), 0},
		{"neg64 min", prog(ldimm64(0, minS64), neg64(0), exit()), minS64},
		{"neg64 -1", prog(mov64i(0, -1), neg64(0), exit()), 1},
		{"neg32 1", prog(mov64i(0, 1), neg32(0), exit()), 0xffffffff},
		{"neg32 min", prog(ldimm64(0, 0x80000000), neg32(0), exit()), 0x80000000},
		{"neg32 drops the high half", prog(ldimm64(0, 0x1ffffffff), neg32(0), exit()), 1},
	} {
		wantRet(t, c.name, c.code, nil, c.want)
	}
}

func TestALUEndian(t *testing.T) {
	const v = 0x123456789abcdef0
	for _, c := range []struct {
		to   uint8
		bits int32
		want uint64
	}{
		{EndToLE, 16, 0xdef0},
		{EndToLE, 32, 0x9abcdef0},
		{EndToLE, 64, v},
		{EndToBE, 16, 0xf0de},
		{EndToBE, 32, 0xf0debc9a},
		{EndToBE, 64, 0xf0debc9a78563412},
	} {
		wantRet(t, fmt.Sprintf("end to=%#x bits=%d", c.to, c.bits),
			prog(ldimm64(0, v), endian(c.to, 0, c.bits), exit()), nil, c.want)
	}
}

func TestALUMovReg(t *testing.T) {
	wantRet(t, "mov64 reg", prog(ldimm64(1, 0x1122334455667788), mov64r(0, 1), exit()), nil, 0x1122334455667788)
	wantRet(t, "mov32 reg", prog(ldimm64(1, 0x1122334455667788), mov32r(0, 1), exit()), nil, 0x55667788)
}

// refJmp is the comparison of COND_JMP in ___bpf_prog_run, written with
// explicit casts.
func refJmp(op uint8, is32 bool, a, b uint64) bool {
	if is32 {
		ua, ub := uint32(a), uint32(b)
		sa, sb := int32(ua), int32(ub)
		switch op {
		case OpJEQ:
			return ua == ub
		case OpJNE:
			return ua != ub
		case OpJGT:
			return ua > ub
		case OpJGE:
			return ua >= ub
		case OpJLT:
			return ua < ub
		case OpJLE:
			return ua <= ub
		case OpJSET:
			return ua&ub != 0
		case OpJSGT:
			return sa > sb
		case OpJSGE:
			return sa >= sb
		case OpJSLT:
			return sa < sb
		case OpJSLE:
			return sa <= sb
		}
		panic("op")
	}
	sa, sb := int64(a), int64(b)
	switch op {
	case OpJEQ:
		return a == b
	case OpJNE:
		return a != b
	case OpJGT:
		return a > b
	case OpJGE:
		return a >= b
	case OpJLT:
		return a < b
	case OpJLE:
		return a <= b
	case OpJSET:
		return a&b != 0
	case OpJSGT:
		return sa > sb
	case OpJSGE:
		return sa >= sb
	case OpJSLT:
		return sa < sb
	case OpJSLE:
		return sa <= sb
	}
	panic("op")
}

var jmpOps = []uint8{OpJEQ, OpJNE, OpJGT, OpJGE, OpJLT, OpJLE, OpJSET, OpJSGT, OpJSGE, OpJSLT, OpJSLE}

var jmpVals = []uint64{0, 1, 2, 0x7fffffff, 0x80000000, 0xffffffff, 0x100000000, 0x100000001, 0x7fffffffffffffff, minS64, minS64 | 1, maxU64}

// jmpProg returns 1 if "if r1 op r2" is taken, else 0.
func jmpProg(cond Insn, pre ...[]Insn) *Code {
	return prog(mov64i(0, 0), pre, cond, ja(1), mov64i(0, 1), exit())
}

func TestJMPSemantics(t *testing.T) {
	for _, op := range jmpOps {
		for _, is32 := range []bool{false, true} {
			for _, a := range jmpVals {
				for _, b := range jmpVals {
					want := uint64(0)
					if refJmp(op, is32, a, b) {
						want = 1
					}
					name := fmt.Sprintf("op=%#x is32=%v a=%#x b=%#x", op, is32, a, b)
					cond := jmpr(op, 1, 2, 1)
					if is32 {
						cond = jmp32r(op, 1, 2, 1)
					}
					wantRet(t, name+" X", jmpProg(cond, ldimm64(1, a), ldimm64(2, b)), nil, want)

					// K form: the immediate is sign-extended to 64 bits, or
					// taken as 32 bits.
					imm := int32(uint32(b))
					if !is32 && int64(imm) != int64(b) {
						continue
					}
					condK := jmpi(op, 1, imm, 1)
					if is32 {
						condK = jmp32i(op, 1, imm, 1)
					}
					wantRet(t, name+" K", jmpProg(condK, ldimm64(1, a)), nil, want)
				}
			}
		}
	}
}

func TestJMPTargets(t *testing.T) {
	// Backward and forward jumps, and JA.
	wantRet(t, "ja forward", prog(mov64i(0, 1), ja(1), mov64i(0, 2), exit()), nil, 1)
	wantRet(t, "count to 10", prog(
		mov64i(0, 0),
		alu64i(OpADD, 0, 1),
		jmpi(OpJLT, 0, 10, -2),
		exit()), nil, 10)
	wantRet(t, "not taken falls through", prog(
		mov64i(0, 1),
		jmpi(OpJEQ, 0, 2, 1),
		mov64i(0, 3),
		exit()), nil, 3)
}

func TestExitReturnsR0(t *testing.T) {
	wantRet(t, "r0 survives", prog(mov64i(6, 5), mov64i(0, 42), exit()), nil, 42)
	wantRet(t, "initial regs", prog(exit()), nil, 0)
}
