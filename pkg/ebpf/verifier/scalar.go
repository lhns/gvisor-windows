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

// The scalar domain: what is known about a 64-bit value. Port of the scalar
// parts of kernel/bpf/verifier.c, kernel/bpf/states.c (scalar_subsumes) and
// include/linux/bpf_verifier.h (struct scalar) at Linux a79543c1.
//
// A scalar is the reduced product of known bits (var_off), a 64-bit arc
// (r64), an arc of the low 32 bits (r32) and a congruence (base + step*k on
// the signed value). scalarBoundsSync is the reduction.
//
// Not ported: the sign-extending moves, signed division and modulo and the
// high multiplications (cpu v4: rejected with EINVAL before they get here).

import (
	"math"
	"math/bits"

	"gvisor.dev/gvisor/pkg/ebpf"
)

// scalar is struct scalar.
type scalar struct {
	varOff ebpf.Tnum
	r64    cnum64
	r32    cnum32
	// The value, as an s64, is base + step*k. Invariant: base < step.
	base, step uint16
	// grewOnce: not a part of the value: it grew once at a loop header
	// (join_range).
	grewOnce bool
	// fromUnproven: the value comes from an unproven insn.
	fromUnproven bool
}

// scalarEqual is scalar_equal.
func scalarEqual(a, b *scalar) bool {
	return a.r64 == b.r64 && a.r32 == b.r32 && a.varOff == b.varOff &&
		a.base == b.base && a.step == b.step
}

// gcd is lib/math/gcd.c.
func gcd(a, b uint16) uint16 {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

func mulOverflowS64(a, b int64) (int64, bool) {
	if a == 0 || b == 0 {
		return 0, false
	}
	p := a * b
	if (a == -1 && b == math.MinInt64) || (b == -1 && a == math.MinInt64) || p/b != a {
		return p, true
	}
	return p, false
}

func addOverflowS64(a, b int64) (int64, bool) {
	s := a + b
	return s, (b > 0 && s < a) || (b < 0 && s > a)
}

func subOverflowS64(a, b int64) (int64, bool) {
	d := a - b
	return d, (b > 0 && d > a) || (b < 0 && d < a)
}

func mulOverflowS32(a, b int32) (int32, bool) {
	p := int64(a) * int64(b)
	return int32(p), p != int64(int32(p))
}

func mulOverflowU32(a, b uint32) (uint32, bool) {
	p := uint64(a) * uint64(b)
	return uint32(p), p>>32 != 0
}

func mulOverflowU64(a, b uint64) (uint64, bool) {
	hi, lo := bits.Mul64(a, b)
	return lo, hi != 0
}

// scalarStepReset is scalar_step_reset.
func scalarStepReset(s *scalar) {
	s.base = 0
	s.step = 1
}

// scalarStepAdd is scalar_step_add.
func scalarStepAdd(dst, a, b *scalar) {
	if a.varOff.IsConst() && !b.varOff.IsConst() {
		a, b = b, a
	}
	// b is d + k * step. A constant has no step.
	var amount int64
	var step uint16
	if b.varOff.IsConst() {
		amount = int64(b.varOff.Value)
		step = a.step
	} else {
		amount = int64(b.base)
		step = gcd(a.step, b.step)
	}
	// Keeping the step needs 2**64 mod step == 0, so reset it if either
	// wrap is possible.
	_, o1 := addOverflowS64(a.r64.smin(), b.r64.smin())
	_, o2 := addOverflowS64(a.r64.smax(), b.r64.smax())
	if step == 1 || o1 || o2 {
		scalarStepReset(dst)
		return
	}
	dst.base = uint16((int(a.base) + int(imod(amount, step))) % int(step))
	dst.step = step
}

// scalarAdd is scalar_add: dst = a + b in each of the four parts. dst can
// be a or b. The sum of reduced scalars is not always reduced: the caller
// calls scalarBoundsSync.
func scalarAdd(dst, a, b *scalar) {
	var tmp scalar
	scalarStepAdd(&tmp, a, b)
	r32 := cnum32Add(a.r32, b.r32)
	r64 := cnum64Add(a.r64, b.r64)
	vo := ebpf.TnumAdd(a.varOff, b.varOff)
	dst.base, dst.step = tmp.base, tmp.step
	dst.r32, dst.r64, dst.varOff = r32, r64, vo
}

// scalarStepScale is scalar_step_scale: the step of dst * amount. The
// ranges are those before the product.
func scalarStepScale(dst *scalar, amount int64) {
	factor := uint64(amount)
	if amount < 0 {
		factor = -uint64(amount)
	}
	// check_mul_overflow(dst->step, factor, &step) with a u16 result.
	_, o0 := mulOverflowU64(uint64(dst.step), factor)
	prod := uint64(dst.step) * factor
	_, o1 := mulOverflowS64(dst.r64.smin(), amount)
	_, o2 := mulOverflowS64(dst.r64.smax(), amount)
	if amount == 0 || o0 || prod > math.MaxUint16 || o1 || o2 {
		scalarStepReset(dst)
		return
	}
	step := uint16(prod)
	dst.base = imod(int64(dst.base)*amount, step)
	dst.step = step
}

// scalarStepCheckUnsigned is scalar_step_check_unsigned: reset the step
// unless all values fit in bits (0 < bits < 64). Call before updating the
// bounds.
func scalarStepCheckUnsigned(s *scalar, bits uint32) {
	if s.r64.umax() >= uint64(1)<<bits {
		scalarStepReset(s)
	}
}

// scalarSetUnknown is scalar_set_unknown.
func scalarSetUnknown(s *scalar) {
	s.varOff = ebpf.TnumUnknown
	s.r64 = cnum64Unbounded
	s.r32 = cnum32Unbounded
	scalarStepReset(s)
}

// scalarSetConst is scalar_set_const.
func scalarSetConst(s *scalar, imm uint64) {
	s.varOff = ebpf.TnumConst(imm)
	s.r64 = cnum64Const(imm)
	s.r32 = cnum32Const(uint32(imm))
	scalarStepReset(s)
}

// markScalar32Known is __mark_scalar32_known.
func markScalar32Known(s *scalar, imm uint64) {
	s.varOff = ebpf.TnumConstSubreg(s.varOff, uint32(imm))
	s.r32 = cnum32Const(uint32(imm))
}

func markScalar32Unbounded(s *scalar) { s.r32 = cnum32Unbounded }
func markScalar64Unbounded(s *scalar) { s.r64 = cnum64Unbounded }

// markScalarUnbounded is __mark_scalar_unbounded: reset the bounds.
func markScalarUnbounded(s *scalar) {
	markScalar64Unbounded(s)
	markScalar32Unbounded(s)
}

func resetScalar64AndTnum(s *scalar) {
	markScalar64Unbounded(s)
	s.varOff = ebpf.TnumUnknown
}

func resetScalar32AndTnum(s *scalar) {
	markScalar32Unbounded(s)
	s.varOff = ebpf.TnumUnknown
}

// scalarIsConst is scalar_is_const.
func scalarIsConst(s *scalar, subreg32 bool) bool {
	if subreg32 {
		return ebpf.TnumSubreg(s.varOff).IsConst()
	}
	return s.varOff.IsConst()
}

// scalarConstValue is scalar_const_value (scalarIsConst must hold).
func scalarConstValue(s *scalar, subreg32 bool) uint64 {
	if subreg32 {
		return ebpf.TnumSubreg(s.varOff).Value
	}
	return s.varOff.Value
}

// cnum32FromTnum is cnum32_from_tnum.
func cnum32FromTnum(t ebpf.Tnum) cnum32 {
	t = ebpf.TnumSubreg(t)
	const smin = uint64(1) << 31
	if t.Mask&smin != 0 || t.Value&smin != 0 {
		// min signed is max(sign bit) | min(other bits), max signed is
		// min(sign bit) | max(other bits).
		return cnum32FromSRange(int32(uint32(t.Value|(t.Mask&smin))),
			int32(uint32(t.Value|(t.Mask&math.MaxInt32))))
	}
	return cnum32FromURange(uint32(t.Value), uint32(t.Value|t.Mask))
}

// cnum64FromTnum is cnum64_from_tnum.
func cnum64FromTnum(t ebpf.Tnum) cnum64 {
	const smin = uint64(1) << 63
	if t.Mask&smin != 0 || t.Value&smin != 0 {
		return cnum64FromSRange(int64(t.Value|(t.Mask&smin)), int64(t.Value|(t.Mask&math.MaxInt64)))
	}
	return cnum64FromURange(t.Value, t.Value|t.Mask)
}

// updateScalar32Bounds is __update_scalar32_bounds.
func updateScalar32Bounds(s *scalar) {
	s.r32.intersectWith(cnum32FromTnum(s.varOff))
}

// updateScalar64Bounds is __update_scalar64_bounds.
func updateScalar64Bounds(s *scalar) {
	s.r64.intersectWith(cnum64FromTnum(s.varOff))

	// Check if u64 and tnum overlap in a single value.
	tnumNext := ebpf.TnumStep(s.varOff, s.r64.umin())
	uminInTnum := s.r64.umin()&^s.varOff.Mask == s.varOff.Value
	tmax := s.varOff.Value | s.varOff.Mask
	switch {
	case uminInTnum && tnumNext > s.r64.umax():
		// The u64 range and the tnum only overlap in umin.
		scalarSetConst(s, s.r64.umin())
	case !uminInTnum && tnumNext == tmax:
		// They only overlap in the maximum value of the tnum.
		scalarSetConst(s, tmax)
	case !uminInTnum && tnumNext <= s.r64.umax() &&
		ebpf.TnumStep(s.varOff, tnumNext) > s.r64.umax():
		// They only overlap in between umin (excluded) and umax.
		scalarSetConst(s, tnumNext)
	}
}

// updateScalarBounds is __update_scalar_bounds.
func updateScalarBounds(s *scalar) {
	updateScalar32Bounds(s)
	updateScalar64Bounds(s)
}

func deduceBounds32From64(s *scalar) { s.r32.intersectWith(cnum32FromCnum64(s.r64)) }
func deduceBounds64From32(s *scalar) { s.r64 = cnum64Cnum32Intersect(s.r64, s.r32) }

// scalarDeduceBounds is __scalar_deduce_bounds.
func scalarDeduceBounds(s *scalar) {
	deduceBounds32From64(s)
	deduceBounds64From32(s)
}

// scalarBoundOffset is __scalar_bound_offset: improve var_off from the
// unsigned bounds.
func scalarBoundOffset(s *scalar) {
	var64Off := ebpf.TnumIntersect(s.varOff, ebpf.TnumRange(s.r64.umin(), s.r64.umax()))
	var32Off := ebpf.TnumIntersect(ebpf.TnumSubreg(var64Off),
		ebpf.TnumRange(uint64(s.r32.umin()), uint64(s.r32.umax())))
	base, step := s.base, s.step

	s.varOff = ebpf.TnumOr(ebpf.TnumClearSubreg(var64Off), var32Off)

	var trailing int
	if base == 0 {
		trailing = bits.TrailingZeros(uint(step))
	} else {
		trailing = minInt(bits.TrailingZeros(uint(base)), bits.TrailingZeros(uint(step)))
	}
	s.varOff = ebpf.TnumAnd(s.varOff, ebpf.TnumConst(^uint64(0)<<uint(trailing)))
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// updateBoundsFromStep is __update_bounds_from_step.
func updateBoundsFromStep(s *scalar) {
	s.r64 = cnum64IntersectLinear(s.r64, s.base, s.step)
	deduceBounds32From64(s)
}

// rangeBoundsViolation is range_bounds_violation.
func rangeBoundsViolation(s *scalar) bool { return s.r32.isEmpty() || s.r64.isEmpty() }

// scalarBoundsSync is scalar_bounds_sync (reg_bounds_sync).
func scalarBoundsSync(s *scalar) {
	// If the input is invalid, exit early.
	if rangeBoundsViolation(s) {
		return
	}
	// We might have learned new bounds from the var_off.
	updateScalarBounds(s)
	// We might have learned something about the sign bit.
	scalarDeduceBounds(s)
	scalarDeduceBounds(s)
	// We might have learned some bits from the bounds.
	scalarBoundOffset(s)
	// Intersecting with the old var_off might have improved the bounds.
	updateScalarBounds(s)
	// base+step must be in sync with r64: last.
	updateBoundsFromStep(s)
}

// constTnumRangeMismatch is const_tnum_range_mismatch.
func constTnumRangeMismatch(s *scalar) bool {
	if !s.varOff.IsConst() {
		return false
	}
	return !s.r64.isConst() || s.r64.base != s.varOff.Value
}

// constTnumRangeMismatch32 is const_tnum_range_mismatch_32.
func constTnumRangeMismatch32(s *scalar) bool {
	if !ebpf.TnumSubregIsConst(s.varOff) {
		return false
	}
	return !s.r32.isConst() || uint64(s.r32.base) != ebpf.TnumSubreg(s.varOff).Value
}

// tnumOverlapsURange is tnum_overlaps_urange: is a member of t in [min, max].
func tnumOverlapsURange(t ebpf.Tnum, min, max uint64) bool {
	next := ebpf.TnumStep(t, min)
	return min&^t.Mask == t.Value || (next > min && next <= max)
}

// tnumOverlapsCnum is tnum_overlaps_cnum: the same for the cnum
// [base, base+size], which wraps at utMax.
func tnumOverlapsCnum(t ebpf.Tnum, base, size, utMax uint64) bool {
	end := (base + size) & utMax
	if base <= end {
		return tnumOverlapsURange(t, base, end)
	}
	return tnumOverlapsURange(t, base, utMax) || tnumOverlapsURange(t, 0, end)
}

// scalarIsEmpty is scalar_is_empty: a range and var_off that do not overlap.
func scalarIsEmpty(s *scalar) bool {
	return rangeBoundsViolation(s) ||
		!tnumOverlapsCnum(s.varOff, s.r64.base, s.r64.size, math.MaxUint64) ||
		!tnumOverlapsCnum(ebpf.TnumSubreg(s.varOff), uint64(s.r32.base), uint64(s.r32.size), math.MaxUint32)
}

// scalarZext32 is scalar_zext32: s = (u32)s. ALU32 results are zero
// extended into the 64-bit register.
func scalarZext32(s *scalar) {
	scalarStepCheckUnsigned(s, 32)
	s.varOff = ebpf.TnumSubreg(s.varOff)
	s.r64 = cnum64Zext32(s.r32)
}

// coerceScalarToSize is coerce_scalar_to_size: truncate to size bytes
// (size < 8).
func coerceScalarToSize(s *scalar, size int) {
	mask := uint64(1)<<(uint(size)*8) - 1

	scalarStepCheckUnsigned(s, uint32(size*8))
	s.varOff = ebpf.TnumCast(s.varOff, uint8(size))
	if s.r64.umin()&^mask == s.r64.umax()&^mask {
		s.r64 = cnum64FromURange(s.r64.umin()&mask, s.r64.umax()&mask)
	} else {
		s.r64 = cnum64FromURange(0, mask)
	}
	// Below 32 bits the 32-bit values are truncated too.
	if size < 4 {
		markScalar32Unbounded(s)
	}
	scalarBoundsSync(s)
}
