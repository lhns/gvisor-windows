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

// Meets, joins, widening and comparison refinement of scalars. Port of
// scalar_intersect, scalars_fit_in_bits, scalar_union, scalar_widen,
// scalars_refine_cond_op, is_scalar_branch_taken and
// simulate_both_branches_taken of kernel/bpf/verifier.c, and of
// scalar_subsumes and range_within of kernel/bpf/states.c (Linux a79543c1).

import (
	"math"
	"math/bits"

	"gvisor.dev/gvisor/pkg/ebpf"
)

// scalarsFitInBits is scalars_fit_in_bits: a == b (mod 2^N) implies a == b
// if both fit in uN or both fit in sN.
func scalarsFitInBits(a, b *scalar, nbits uint32) bool {
	umax := uint64(1)<<nbits - 1
	if nbits >= 64 {
		umax = math.MaxUint64
	}
	smax := int64(umax >> 1)
	return (a.r64.umax() <= umax && b.r64.umax() <= umax) ||
		(a.r64.smin() >= -smax-1 && a.r64.smax() <= smax &&
			b.r64.smin() >= -smax-1 && b.r64.smax() <= smax)
}

// scalarIntersect is scalar_intersect: the values of dst and src are equal
// in their low nbits bits, dst becomes the intersection. Fewer than 32 bits
// say nothing about a range. It returns false if the intersection is empty;
// dst does not change then.
func scalarIntersect(dst, src *scalar, nbits uint32) bool {
	a, b := dst.varOff, src.varOff
	s := *dst

	if scalarsFitInBits(dst, src, nbits) {
		nbits = 64
	}
	if nbits < 64 {
		b = ebpf.TnumOr(ebpf.TnumCast(b, uint8(nbits/8)), ebpf.TnumLshift(ebpf.TnumUnknown, uint8(nbits)))
	}
	// tnum_intersect() of two tnums that don't overlap is not empty.
	if !ebpf.TnumOverlap(a, b) {
		return false
	}
	s.varOff = ebpf.TnumIntersect(a, b)
	// Equal in 64 bits is equal in the low 32 bits too.
	if nbits >= 32 {
		s.r32 = cnum32Intersect(dst.r32, src.r32)
	}
	if nbits == 64 {
		s.r64 = cnum64Intersect(dst.r64, src.r64)
		if src.step%dst.step == 0 {
			if src.base%dst.step != dst.base {
				return false
			}
			s.step = src.step
			s.base = src.base
		}
		s.r64 = cnum64IntersectLinear(s.r64, s.base, s.step)
	}
	scalarBoundsSync(&s)
	if scalarIsEmpty(&s) || constTnumRangeMismatch(&s) || constTnumRangeMismatch32(&s) {
		return false
	}
	*dst = s
	return true
}

// scalarWiden is scalar_widen: s is what old became after a trip around a
// cycle, old included. The end of the range that moved will move again: move
// it to a threshold where it can stop (min/maxThreshold are the caller's
// guess). Each threshold only makes the range larger.
func scalarWiden(s, old *scalar, minThreshold, maxThreshold int64) {
	moved := s.r64 != old.r64 || s.r32 != old.r32
	lo, hi := s.r64.smin(), s.r64.smax()

	// Only the step got weaker. It comes to rest without help.
	if !moved && s.varOff == old.varOff {
		return
	}
	if hi > old.r64.smax() {
		var threshold int64
		switch {
		case hi <= 0:
			threshold = 0
		case hi <= math.MaxInt32:
			threshold = math.MaxInt32
		case hi <= math.MaxUint32:
			threshold = math.MaxUint32
		default:
			threshold = math.MaxInt64
		}
		hi = min(threshold, maxThreshold)
	}
	if lo < old.r64.smin() {
		var threshold int64
		switch {
		case lo >= 0:
			threshold = 0
		case lo >= math.MinInt32:
			threshold = math.MinInt32
		default:
			threshold = math.MinInt64
		}
		lo = max(threshold, minThreshold)
	}
	if lo == math.MinInt64 && hi == math.MaxInt64 {
		scalarSetUnknown(s)
		return
	}
	// A fixed threshold is a guess: what gets past S32_MAX, U32_MAX or
	// S32_MIN and out of 32 bits wraps in the next trip.
	if (hi == math.MaxInt64 && (old.r64.smax() == math.MaxInt32 || old.r64.smax() == math.MaxUint32)) ||
		(lo == math.MinInt64 && old.r64.smin() == math.MinInt32) {
		scalarSetUnknown(s)
		return
	}
	// Every part has to include what it did before, hence no
	// scalarBoundsSync.
	s.r64 = cnum64Union(s.r64, cnum64FromSRange(lo, hi))
	switch {
	case lo >= 0 && hi <= math.MaxUint32:
		s.r32 = cnum32Union(s.r32, cnum32FromURange(uint32(lo), uint32(hi)))
		s.varOff = ebpf.TnumUnion(s.varOff, ebpf.TnumRange(uint64(lo), uint64(hi)))
	case lo >= math.MinInt32 && hi <= math.MaxInt32:
		s.r32 = cnum32Union(s.r32, cnum32FromSRange(int32(lo), int32(hi)))
		s.varOff = ebpf.TnumUnknown
	default:
		s.r32 = cnum32Unbounded
		if lo >= 0 {
			s.varOff = ebpf.TnumUnion(s.varOff, ebpf.TnumRange(uint64(lo), uint64(hi)))
		} else {
			s.varOff = ebpf.TnumUnknown
		}
	}
	// No range moved: the known bits or the step got weaker; the step gives
	// way to one of its divisors only.
	if moved {
		scalarStepReset(s)
	}
}

func absS64(v int64) uint64 {
	if v < 0 {
		return -uint64(v)
	}
	return uint64(v)
}

// scalarUnion is scalar_union: acc = acc join src.
func scalarUnion(acc, src *scalar) {
	accConst, srcConst := acc.r64.isConst(), src.r64.isConst()
	// A constant is its own base. Its step is 0: every number divides 0.
	a := int64(acc.base)
	if accConst {
		a = acc.r64.smin()
	}
	b := int64(src.base)
	if srcConst {
		b = src.r64.smin()
	}
	var as, bs uint16
	if !accConst {
		as = acc.step
	}
	if !srcConst {
		bs = src.step
	}
	step := gcd(as, bs)

	acc.r64 = cnum64Union(acc.r64, src.r64)
	acc.r32 = cnum32Union(acc.r32, src.r32)
	acc.varOff = ebpf.TnumUnion(acc.varOff, src.varOff)

	// a + s*k and b + t*k are both of the form a + gcd(s, t, a-b)*k.
	diff, ov := subOverflowS64(a, b)
	if ov || (step == 0 && (diff > math.MaxUint16 || diff < -math.MaxUint16)) {
		step = 1
	} else {
		if step != 0 {
			step = gcd(step, imod(diff, step))
		} else {
			step = uint16(absS64(diff))
		}
		if step == 0 {
			step = 1
		}
	}
	acc.step = step
	acc.base = imod(a, step)
	// No bounds sync: every part has to include that part of both inputs.
}

// rangeWithin is range_within (states.c): cur's range satisfies old's.
func rangeWithin(old, cur *scalar) bool {
	if !cnum64IsSubset(old.r64, cur.r64) || !cnum32IsSubset(old.r32, cur.r32) {
		return false
	}
	if old.step <= 1 {
		return true
	}
	if cur.r64.isConst() {
		return imod(cur.r64.smin(), old.step) == old.base
	}
	// cur.step must be divisible by old.step, and cur.base start at an
	// integer number of old.step steps from old.base.
	return cur.step%old.step == 0 && (int(cur.base)-int(old.base))%int(old.step) == 0
}

// scalarSubsumes is scalar_subsumes (states.c).
func scalarSubsumes(old, cur *scalar) bool {
	return rangeWithin(old, cur) && ebpf.TnumIn(old.varOff, cur.varOff)
}

// bpfFlipOpcode is bpf_flip_opcode: "a op b" into "b op a".
func bpfFlipOpcode(opcode uint8) uint8 {
	switch opcode {
	case ebpf.OpJEQ, ebpf.OpJNE, ebpf.OpJSET:
		return opcode
	case ebpf.OpJGE:
		return ebpf.OpJLE
	case ebpf.OpJGT:
		return ebpf.OpJLT
	case ebpf.OpJLE:
		return ebpf.OpJGE
	case ebpf.OpJLT:
		return ebpf.OpJGT
	case ebpf.OpJSGE:
		return ebpf.OpJSLE
	case ebpf.OpJSGT:
		return ebpf.OpJSLT
	case ebpf.OpJSLE:
		return ebpf.OpJSGE
	case ebpf.OpJSLT:
		return ebpf.OpJSGT
	}
	return 0
}

// jsetNot is BPF_JSET | BPF_X, how bpf_rev_opcode denotes the reverse of
// JSET.
const jsetNot = ebpf.OpJSET | ebpf.SrcX

// bpfRevOpcode is bpf_rev_opcode: the opcode of the false branch.
func bpfRevOpcode(opcode uint8) uint8 {
	switch opcode {
	case ebpf.OpJEQ:
		return ebpf.OpJNE
	case ebpf.OpJNE:
		return ebpf.OpJEQ
	case ebpf.OpJSET:
		return jsetNot
	case jsetNot:
		return ebpf.OpJSET
	case ebpf.OpJGE:
		return ebpf.OpJLT
	case ebpf.OpJGT:
		return ebpf.OpJLE
	case ebpf.OpJLE:
		return ebpf.OpJGT
	case ebpf.OpJLT:
		return ebpf.OpJGE
	case ebpf.OpJSGE:
		return ebpf.OpJSLT
	case ebpf.OpJSGT:
		return ebpf.OpJSLE
	case ebpf.OpJSLE:
		return ebpf.OpJSGT
	case ebpf.OpJSLT:
		return ebpf.OpJSGE
	}
	return 0
}

// scalarsRefineCondOp is scalars_refine_cond_op: refine range knowledge for
// "a op b".
func scalarsRefineCondOp(a, b *scalar, opcode uint8, isJmp32 bool) {
	// Reuse the LE/LT/SLE/SLT logic for GE/GT/SGE/SGT.
	switch opcode {
	case ebpf.OpJGE, ebpf.OpJGT, ebpf.OpJSGE, ebpf.OpJSGT:
		opcode = bpfFlipOpcode(opcode)
		a, b = b, a
	}

	switch opcode {
	case ebpf.OpJEQ:
		if isJmp32 {
			a.r32 = cnum32Intersect(a.r32, b.r32)
			b.r32 = a.r32
			t := ebpf.TnumIntersect(ebpf.TnumSubreg(a.varOff), ebpf.TnumSubreg(b.varOff))
			a.varOff = ebpf.TnumWithSubreg(a.varOff, t)
			b.varOff = ebpf.TnumWithSubreg(b.varOff, t)
		} else {
			a.r64 = cnum64Intersect(a.r64, b.r64)
			b.r64 = a.r64
			a.varOff = ebpf.TnumIntersect(a.varOff, b.varOff)
			b.varOff = a.varOff
		}
	case ebpf.OpJNE:
		if !scalarIsConst(b, isJmp32) {
			a, b = b, a
		}
		if !scalarIsConst(b, isJmp32) {
			break
		}
		// Recompute the bound of a if b is a const and is exactly the edge
		// of a: intersect with the complement of [val, val].
		val := scalarConstValue(b, isJmp32)
		if isJmp32 {
			a.r32.intersectWith(cnum32{uint32(val) + 1, math.MaxUint32 - 1})
		} else {
			a.r64.intersectWith(cnum64{val + 1, math.MaxUint64 - 1})
		}
	case ebpf.OpJSET:
		if !scalarIsConst(b, isJmp32) {
			a, b = b, a
		}
		if !scalarIsConst(b, isJmp32) {
			break
		}
		val := scalarConstValue(b, isJmp32)
		// Only a single-bit value tells which bit is set.
		if bits.OnesCount64(val) != 1 {
			break
		}
		if isJmp32 {
			t := ebpf.TnumOr(ebpf.TnumSubreg(a.varOff), ebpf.TnumConst(val))
			a.varOff = ebpf.TnumWithSubreg(a.varOff, t)
		} else {
			a.varOff = ebpf.TnumOr(a.varOff, ebpf.TnumConst(val))
		}
	case jsetNot: // the reverse of BPF_JSET
		if !scalarIsConst(b, isJmp32) {
			a, b = b, a
		}
		if !scalarIsConst(b, isJmp32) {
			break
		}
		val := scalarConstValue(b, isJmp32)
		// Forget the ranges before narrowing tnums, to avoid invariant
		// violations on a dead branch.
		markScalarUnbounded(a)
		scalarStepReset(a)
		if isJmp32 {
			t := ebpf.TnumAnd(ebpf.TnumSubreg(a.varOff), ebpf.TnumConst(^val))
			a.varOff = ebpf.TnumWithSubreg(a.varOff, t)
		} else {
			a.varOff = ebpf.TnumAnd(a.varOff, ebpf.TnumConst(^val))
		}
	case ebpf.OpJLE:
		if isJmp32 {
			a.r32.intersectWithURange(0, b.r32.umax())
			b.r32.intersectWithURange(a.r32.umin(), math.MaxUint32)
		} else {
			a.r64.intersectWithURange(0, b.r64.umax())
			b.r64.intersectWithURange(a.r64.umin(), math.MaxUint64)
		}
	case ebpf.OpJLT:
		if isJmp32 {
			a.r32.intersectWithURange(0, b.r32.umax()-1)
			b.r32.intersectWithURange(a.r32.umin()+1, math.MaxUint32)
		} else {
			a.r64.intersectWithURange(0, b.r64.umax()-1)
			b.r64.intersectWithURange(a.r64.umin()+1, math.MaxUint64)
		}
	case ebpf.OpJSLE:
		if isJmp32 {
			a.r32.intersectWithSRange(math.MinInt32, b.r32.smax())
			b.r32.intersectWithSRange(a.r32.smin(), math.MaxInt32)
		} else {
			a.r64.intersectWithSRange(math.MinInt64, b.r64.smax())
			b.r64.intersectWithSRange(a.r64.smin(), math.MaxInt64)
		}
	case ebpf.OpJSLT:
		if isJmp32 {
			a.r32.intersectWithSRange(math.MinInt32, b.r32.smax()-1)
			b.r32.intersectWithSRange(a.r32.smin()+1, math.MaxInt32)
		} else {
			a.r64.intersectWithSRange(math.MinInt64, b.r64.smax()-1)
			b.r64.intersectWithSRange(a.r64.smin()+1, math.MaxInt64)
		}
	}
}

// branchRegs are the operands of a conditional jump as each branch refines
// them (env->false_reg1, false_reg2, true_reg1, true_reg2).
type branchRegs struct{ f1, f2, t1, t2 scalar }

// simulateBothBranchesTaken is simulate_both_branches_taken: refine copies
// of both operands for both branches; an empty result means that branch is
// dead. Returns 1 (only the jump), 0 (only the fall-through) or -1.
func simulateBothBranchesTaken(r1, r2 *scalar, opcode uint8, isJmp32 bool) int {
	var b branchRegs
	return simulateBothBranchesTakenInto(r1, r2, opcode, isJmp32, &b)
}

// simulateBothBranchesTakenInto is simulate_both_branches_taken, leaving the
// refined operands in b (the kernel refines env->false_reg1 and the others
// in place, and check_cond_jmp_op takes them from there).
func simulateBothBranchesTakenInto(r1, r2 *scalar, opcode uint8, isJmp32 bool, b *branchRegs) int {
	b.f1, b.f2, b.t1, b.t2 = *r1, *r2, *r1, *r2

	// Fallthrough (FALSE) branch.
	scalarsRefineCondOp(&b.f1, &b.f2, bpfRevOpcode(opcode), isJmp32)
	scalarBoundsSync(&b.f1)
	scalarBoundsSync(&b.f2)
	// Jump (TRUE) branch.
	scalarsRefineCondOp(&b.t1, &b.t2, opcode, isJmp32)
	scalarBoundsSync(&b.t1)
	scalarBoundsSync(&b.t2)
	if scalarIsEmpty(&b.f1) || scalarIsEmpty(&b.f2) {
		return 1
	}
	if scalarIsEmpty(&b.t1) || scalarIsEmpty(&b.t2) {
		return 0
	}
	return -1
}

// scalarBranchTaken is is_scalar_branch_taken: the direction of "if (r1 op
// r2) goto": 1 taken, 0 not taken, -1 unknown. same says r1 and r2 are the
// same register. Both must be scalars.
func scalarBranchTaken(r1, r2 *scalar, opcode uint8, isJmp32, same bool) int {
	var b branchRegs
	return scalarBranchTakenInto(r1, r2, opcode, isJmp32, same, &b)
}

// scalarBranchTakenInto is is_scalar_branch_taken. When it has to simulate
// both branches, b gets the refined operands: they stand for the operands
// as they were passed, not as swapped for JSET below.
func scalarBranchTakenInto(r1, r2 *scalar, opcode uint8, isJmp32, same bool, b *branchRegs) int {
	o1, o2 := r1, r2
	sub := func(s *scalar) (t ebpf.Tnum, umin, umax uint64, smin, smax int64) {
		if isJmp32 {
			return ebpf.TnumSubreg(s.varOff), uint64(s.r32.umin()), uint64(s.r32.umax()),
				int64(s.r32.smin()), int64(s.r32.smax())
		}
		return s.varOff, s.r64.umin(), s.r64.umax(), s.r64.smin(), s.r64.smax()
	}
	t1, umin1, umax1, smin1, smax1 := sub(r1)
	t2, umin2, umax2, smin2, smax2 := sub(r2)

	if same {
		switch opcode {
		case ebpf.OpJGE, ebpf.OpJLE, ebpf.OpJSGE, ebpf.OpJSLE, ebpf.OpJEQ:
			return 1
		case ebpf.OpJGT, ebpf.OpJLT, ebpf.OpJSGT, ebpf.OpJSLT, ebpf.OpJNE:
			return 0
		case ebpf.OpJSET:
			if t1.IsConst() {
				if t1.Value != 0 {
					return 1
				}
				return 0
			}
			if smin1 <= 0 && smax1 >= 0 {
				return -1
			}
			return 1
		}
		return -1
	}

	b2i := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	switch opcode {
	case ebpf.OpJEQ:
		if t1.IsConst() && t2.IsConst() {
			return b2i(t1.Value == t2.Value)
		}
		if !ebpf.TnumOverlap(t1, t2) {
			return 0
		}
		if umin1 > umax2 || umax1 < umin2 {
			return 0
		}
		if smin1 > smax2 || smax1 < smin2 {
			return 0
		}
		if !isJmp32 {
			if r1.r32.umin() > r2.r32.umax() || r1.r32.umax() < r2.r32.umin() {
				return 0
			}
			if r1.r32.smin() > r2.r32.smax() || r1.r32.smax() < r2.r32.smin() {
				return 0
			}
		}
	case ebpf.OpJNE:
		if t1.IsConst() && t2.IsConst() {
			return b2i(t1.Value != t2.Value)
		}
		if !ebpf.TnumOverlap(t1, t2) {
			return 1
		}
		if umin1 > umax2 || umax1 < umin2 {
			return 1
		}
		if smin1 > smax2 || smax1 < smin2 {
			return 1
		}
		if !isJmp32 {
			if r1.r32.umin() > r2.r32.umax() || r1.r32.umax() < r2.r32.umin() {
				return 1
			}
			if r1.r32.smin() > r2.r32.smax() || r1.r32.smax() < r2.r32.smin() {
				return 1
			}
		}
	case ebpf.OpJSET:
		if !scalarIsConst(r2, isJmp32) {
			r1, r2 = r2, r1
			t1, t2 = t2, t1
		}
		if !scalarIsConst(r2, isJmp32) {
			return -1
		}
		if (^t1.Mask&t1.Value)&t2.Value != 0 {
			return 1
		}
		if (t1.Mask|t1.Value)&t2.Value == 0 {
			return 0
		}
	case ebpf.OpJGT:
		if umin1 > umax2 {
			return 1
		} else if umax1 <= umin2 {
			return 0
		}
	case ebpf.OpJSGT:
		if smin1 > smax2 {
			return 1
		} else if smax1 <= smin2 {
			return 0
		}
	case ebpf.OpJLT:
		if umax1 < umin2 {
			return 1
		} else if umin1 >= umax2 {
			return 0
		}
	case ebpf.OpJSLT:
		if smax1 < smin2 {
			return 1
		} else if smin1 >= smax2 {
			return 0
		}
	case ebpf.OpJGE:
		if umin1 >= umax2 {
			return 1
		} else if umax1 < umin2 {
			return 0
		}
	case ebpf.OpJSGE:
		if smin1 >= smax2 {
			return 1
		} else if smax1 < smin2 {
			return 0
		}
	case ebpf.OpJLE:
		if umax1 <= umin2 {
			return 1
		} else if umin1 > umax2 {
			return 0
		}
	case ebpf.OpJSLE:
		if smax1 <= smin2 {
			return 1
		} else if smin1 > smax2 {
			return 0
		}
	}
	return simulateBothBranchesTakenInto(o1, o2, opcode, isJmp32, b)
}
