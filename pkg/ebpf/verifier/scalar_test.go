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

import (
	"math"
	"math/bits"
	"math/rand"
	"testing"

	"gvisor.dev/gvisor/pkg/ebpf"
)

// holds reports whether the concrete value v is a possible value of s.
func (s *scalar) holds(v uint64) bool {
	return s.r64.contains(v) && s.r32.contains(uint32(v)) && s.varOff.Contains(v) &&
		(s.step <= 1 || imod(int64(v), s.step) == s.base)
}

// setOf builds the abstraction of a concrete set by joining constants, as a
// loop header would.
func setOf(vals []uint64) scalar {
	var s scalar
	scalarSetConst(&s, vals[0])
	for _, v := range vals[1:] {
		var c scalar
		scalarSetConst(&c, v)
		scalarUnion(&s, &c)
	}
	return s
}

var interesting = []uint64{
	0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 33, 63, 64, 100, 255, 256, 1000, 4095, 4096,
	0x7fffffff, 0x80000000, 0xffffffff, 0x100000000, 0x1ffffffff,
	0x7fffffffffffffff, 0x8000000000000000, 0xfffffffffffffffe, 0xffffffffffffffff,
	math.MaxUint64 - 7, 1<<63 + 8, 0xffffffff00000000, 0x00000000fffffff0,
}

func randVals(r *rand.Rand) []uint64 {
	n := 1 + r.Intn(4)
	out := make([]uint64, n)
	base := interesting[r.Intn(len(interesting))]
	for i := range out {
		switch r.Intn(4) {
		case 0:
			out[i] = interesting[r.Intn(len(interesting))]
		case 1:
			out[i] = base + uint64(r.Intn(40))
		case 2:
			out[i] = base + uint64(r.Intn(9))*4
		default:
			out[i] = r.Uint64()
		}
	}
	return out
}

func alu(op uint8, wide bool) *ebpf.Insn {
	class := uint8(ebpf.ClassALU)
	if wide {
		class = ebpf.ClassALU64
	}
	return &ebpf.Insn{Op: op | ebpf.SrcX | class}
}

func concreteALU(op uint8, wide bool, x, y uint64) uint64 {
	if !wide {
		a, b := uint32(x), uint32(y)
		var r uint32
		switch op {
		case ebpf.OpADD:
			r = a + b
		case ebpf.OpSUB:
			r = a - b
		case ebpf.OpMUL:
			r = a * b
		case ebpf.OpDIV:
			if b != 0 {
				r = a / b
			}
		case ebpf.OpMOD:
			r = a
			if b != 0 {
				r = a % b
			}
		case ebpf.OpAND:
			r = a & b
		case ebpf.OpOR:
			r = a | b
		case ebpf.OpXOR:
			r = a ^ b
		case ebpf.OpLSH:
			r = a << (b & 31)
		case ebpf.OpRSH:
			r = a >> (b & 31)
		case ebpf.OpARSH:
			r = uint32(int32(a) >> (b & 31))
		case ebpf.OpNEG:
			r = -a
		case ebpf.OpMOV:
			r = b
		}
		return uint64(r)
	}
	switch op {
	case ebpf.OpADD:
		return x + y
	case ebpf.OpSUB:
		return x - y
	case ebpf.OpMUL:
		return x * y
	case ebpf.OpDIV:
		if y == 0 {
			return 0
		}
		return x / y
	case ebpf.OpMOD:
		if y == 0 {
			return x
		}
		return x % y
	case ebpf.OpAND:
		return x & y
	case ebpf.OpOR:
		return x | y
	case ebpf.OpXOR:
		return x ^ y
	case ebpf.OpLSH:
		return x << (y & 63)
	case ebpf.OpRSH:
		return x >> (y & 63)
	case ebpf.OpARSH:
		return uint64(int64(x) >> (y & 63))
	case ebpf.OpNEG:
		return -x
	case ebpf.OpMOV:
		return y
	}
	return 0
}

// TestScalarAluSound checks every transfer function against the concrete
// operation on sampled members of random operands.
func TestScalarAluSound(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	ops := []uint8{ebpf.OpADD, ebpf.OpSUB, ebpf.OpMUL, ebpf.OpDIV, ebpf.OpMOD, ebpf.OpAND, ebpf.OpOR,
		ebpf.OpXOR, ebpf.OpLSH, ebpf.OpRSH, ebpf.OpARSH, ebpf.OpNEG, ebpf.OpMOV}
	for iter := 0; iter < 20000; iter++ {
		xs, ys := randVals(r), randVals(r)
		a, b := setOf(xs), setOf(ys)
		if iter%2 == 0 {
			scalarBoundsSync(&a)
			scalarBoundsSync(&b)
		}
		for _, wide := range []bool{true, false} {
			op := ops[r.Intn(len(ops))]
			dst := a
			scalarAlu(&dst, &b, alu(op, wide))
			if rangeBoundsViolation(&dst) {
				t.Fatalf("op %#x wide=%v on %v and %v: empty result", op, wide, xs, ys)
			}
			for _, x := range xs {
				for _, y := range ys {
					if v := concreteALU(op, wide, x, y); !dst.holds(v) {
						t.Fatalf("op %#x wide=%v: %#x op %#x = %#x not in result %+v (inputs %+v, %+v)",
							op, wide, x, y, v, dst, a, b)
					}
				}
			}
		}
	}
}

func TestScalarByteSwapSound(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	for iter := 0; iter < 2000; iter++ {
		xs := randVals(r)
		a := setOf(xs)
		for _, size := range []int32{16, 32, 64} {
			for _, c := range []struct {
				op   uint8
				swap bool // concrete swap?
			}{{ebpf.ClassALU64, true}, {ebpf.ClassALU, true /*to_be*/}} {
				insn := &ebpf.Insn{Op: ebpf.OpEND | c.op, Imm: size}
				if c.op == ebpf.ClassALU {
					insn.Op |= ebpf.EndToBE
				}
				dst := a
				var src scalar
				scalarSetConst(&src, 0)
				scalarAlu(&dst, &src, insn)
				for _, x := range xs {
					var v uint64
					switch size {
					case 16:
						v = uint64(bits.ReverseBytes16(uint16(x)))
					case 32:
						v = uint64(bits.ReverseBytes32(uint32(x)))
					default:
						v = bits.ReverseBytes64(x)
					}
					if !dst.holds(v) {
						t.Fatalf("bswap%d of %#x = %#x not in %+v", size, x, v, dst)
					}
				}
			}
		}
	}
}

func TestScalarUnionWidenSound(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	for iter := 0; iter < 5000; iter++ {
		xs, ys := randVals(r), randVals(r)
		a, b := setOf(xs), setOf(ys)
		u := a
		scalarUnion(&u, &b)
		for _, v := range append(append([]uint64{}, xs...), ys...) {
			if !u.holds(v) {
				t.Fatalf("union of %v and %v misses %#x: %+v", xs, ys, v, u)
			}
		}
		if !scalarSubsumes(&u, &a) || !scalarSubsumes(&u, &b) {
			t.Fatalf("union %+v does not subsume its inputs %+v %+v", u, a, b)
		}
		w := u
		scalarWiden(&w, &a, math.MinInt64, math.MaxInt64)
		for _, v := range append(append([]uint64{}, xs...), ys...) {
			if !w.holds(v) {
				t.Fatalf("widen misses %#x: %+v from %+v", v, w, u)
			}
		}
	}
}

func TestScalarIntersectSound(t *testing.T) {
	r := rand.New(rand.NewSource(4))
	for iter := 0; iter < 5000; iter++ {
		xs := randVals(r)
		// Two different views of the same values.
		a := setOf(xs)
		b := setOf(append(xs, randVals(r)...))
		d := a
		if !scalarIntersect(&d, &b, 64) {
			t.Fatalf("intersect of a set with a superset is empty: %+v %+v", a, b)
		}
		for _, v := range xs {
			if !d.holds(v) {
				t.Fatalf("intersect misses %#x", v)
			}
		}
	}
}

func holdsCond(op uint8, jmp32 bool, x, y uint64) bool {
	if jmp32 {
		a, b := uint32(x), uint32(y)
		switch op {
		case ebpf.OpJEQ:
			return a == b
		case ebpf.OpJNE:
			return a != b
		case ebpf.OpJSET:
			return a&b != 0
		case ebpf.OpJGT:
			return a > b
		case ebpf.OpJGE:
			return a >= b
		case ebpf.OpJLT:
			return a < b
		case ebpf.OpJLE:
			return a <= b
		case ebpf.OpJSGT:
			return int32(a) > int32(b)
		case ebpf.OpJSGE:
			return int32(a) >= int32(b)
		case ebpf.OpJSLT:
			return int32(a) < int32(b)
		case ebpf.OpJSLE:
			return int32(a) <= int32(b)
		}
	}
	switch op {
	case ebpf.OpJEQ:
		return x == y
	case ebpf.OpJNE:
		return x != y
	case ebpf.OpJSET:
		return x&y != 0
	case ebpf.OpJGT:
		return x > y
	case ebpf.OpJGE:
		return x >= y
	case ebpf.OpJLT:
		return x < y
	case ebpf.OpJLE:
		return x <= y
	case ebpf.OpJSGT:
		return int64(x) > int64(y)
	case ebpf.OpJSGE:
		return int64(x) >= int64(y)
	case ebpf.OpJSLT:
		return int64(x) < int64(y)
	case ebpf.OpJSLE:
		return int64(x) <= int64(y)
	}
	return false
}

// TestScalarCondSound checks the refinement of both branches and the branch
// direction against the concrete comparison.
func TestScalarCondSound(t *testing.T) {
	r := rand.New(rand.NewSource(5))
	ops := []uint8{ebpf.OpJEQ, ebpf.OpJNE, ebpf.OpJSET, ebpf.OpJGT, ebpf.OpJGE, ebpf.OpJLT, ebpf.OpJLE,
		ebpf.OpJSGT, ebpf.OpJSGE, ebpf.OpJSLT, ebpf.OpJSLE}
	for iter := 0; iter < 20000; iter++ {
		xs, ys := randVals(r), randVals(r)
		a, b := setOf(xs), setOf(ys)
		scalarBoundsSync(&a)
		scalarBoundsSync(&b)
		op := ops[r.Intn(len(ops))]
		jmp32 := r.Intn(2) == 0

		dir := scalarBranchTaken(&a, &b, op, jmp32, false)
		tr1, tr2, fa1, fa2 := a, b, a, b
		scalarsRefineCondOp(&tr1, &tr2, op, jmp32)
		scalarBoundsSync(&tr1)
		scalarBoundsSync(&tr2)
		scalarsRefineCondOp(&fa1, &fa2, bpfRevOpcode(op), jmp32)
		scalarBoundsSync(&fa1)
		scalarBoundsSync(&fa2)
		for _, x := range xs {
			for _, y := range ys {
				c := holdsCond(op, jmp32, x, y)
				if dir == 1 && !c || dir == 0 && c {
					t.Fatalf("op %#x jmp32=%v: branch_taken=%d but %#x,%#x gives %v", op, jmp32, dir, x, y, c)
				}
				if c && !(tr1.holds(x) && tr2.holds(y)) {
					t.Fatalf("op %#x jmp32=%v: true branch drops %#x,%#x (%+v %+v)", op, jmp32, x, y, tr1, tr2)
				}
				if !c && !(fa1.holds(x) && fa2.holds(y)) {
					t.Fatalf("op %#x jmp32=%v: false branch drops %#x,%#x (%+v %+v)", op, jmp32, x, y, fa1, fa2)
				}
			}
		}
	}
}

func TestScalarKnownCases(t *testing.T) {
	// r = (u32)unknown & 0xff: bounds [0, 255], var_off (0; 0xff).
	var s, m scalar
	scalarSetUnknown(&s)
	scalarSetConst(&m, 0xff)
	scalarAlu(&s, &m, alu(ebpf.OpAND, true))
	if s.r64.umin() != 0 || s.r64.umax() != 0xff || s.varOff != (ebpf.Tnum{Value: 0, Mask: 0xff}) {
		t.Errorf("and 0xff: %+v", s)
	}
	// << 2 keeps a step of 4 for a bounded value.
	scalarAlu(&s, func() *scalar { var c scalar; scalarSetConst(&c, 2); return &c }(), alu(ebpf.OpLSH, true))
	if s.r64.umax() != 0x3fc || s.varOff.Mask != 0x3fc {
		t.Errorf("lsh 2: %+v", s)
	}
	// x / 0 = 0, x % 0 = x.
	var z, x scalar
	scalarSetConst(&z, 0)
	scalarSetUnknown(&x)
	d := x
	scalarAlu(&d, &z, alu(ebpf.OpDIV, true))
	if !d.varOff.EqualsConst(0) {
		t.Errorf("div by zero: %+v", d)
	}
	d = x
	scalarAlu(&d, &z, alu(ebpf.OpMOD, true))
	if !d.varOff.IsUnknown() {
		t.Errorf("mod by zero: %+v", d)
	}
	// Branch direction on constants and on a known-negative range.
	var c5, c7 scalar
	scalarSetConst(&c5, 5)
	scalarSetConst(&c7, 7)
	if scalarBranchTaken(&c5, &c7, ebpf.OpJLT, false, false) != 1 || scalarBranchTaken(&c5, &c7, ebpf.OpJEQ, false, false) != 0 {
		t.Errorf("const branches")
	}
	if scalarBranchTaken(&c5, &c5, ebpf.OpJNE, false, true) != 0 {
		t.Errorf("same register jne")
	}
	// A 32-bit op zero extends: w1 += 1 on 0xffffffff gives 0.
	var w scalar
	scalarSetConst(&w, 0xffffffff)
	one := scalar{}
	scalarSetConst(&one, 1)
	scalarAlu(&w, &one, alu(ebpf.OpADD, false))
	if !w.varOff.EqualsConst(0) {
		t.Errorf("alu32 wrap: %+v", w)
	}
}
