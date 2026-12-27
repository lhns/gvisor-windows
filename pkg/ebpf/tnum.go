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
	"math/bits"
)

// Tnum is a tracked (tristate) number: each bit is known 0, known 1 or
// unknown. Value holds the known-1 bits, Mask the unknown bits; they never
// overlap in a well-formed Tnum.
//
// Port of kernel/bpf/tnum.c and include/linux/tnum.h at Linux a79543c1; the
// functions keep the kernel's names in Go form.
type Tnum struct {
	Value uint64
	Mask  uint64
}

// TnumUnknown is tnum_unknown: a completely unknown value.
var TnumUnknown = Tnum{0, ^uint64(0)}

// TnumConst is tnum_const.
func TnumConst(value uint64) Tnum { return Tnum{value, 0} }

// TnumRange is tnum_range: the smallest tnum containing [min, max].
func TnumRange(min, max uint64) Tnum {
	chi := min ^ max
	n := bits.Len64(chi) // fls64
	// Special case, needed because 1<<64 is undefined in C.
	if n > 63 {
		return TnumUnknown
	}
	delta := uint64(1)<<uint(n) - 1
	return Tnum{min &^ delta, delta}
}

// TnumLshift is tnum_lshift.
func TnumLshift(a Tnum, shift uint8) Tnum {
	return Tnum{a.Value << shift, a.Mask << shift}
}

// TnumRshift is tnum_rshift.
func TnumRshift(a Tnum, shift uint8) Tnum {
	return Tnum{a.Value >> shift, a.Mask >> shift}
}

// TnumArshift is tnum_arshift. insnBitness is 32 or 64.
func TnumArshift(a Tnum, minShift, insnBitness uint8) Tnum {
	if insnBitness == 32 {
		return Tnum{
			uint64(uint32(int32(a.Value) >> minShift)),
			uint64(uint32(int32(a.Mask) >> minShift)),
		}
	}
	return Tnum{
		uint64(int64(a.Value) >> minShift),
		uint64(int64(a.Mask) >> minShift),
	}
}

// TnumAdd is tnum_add.
func TnumAdd(a, b Tnum) Tnum {
	sm := a.Mask + b.Mask
	sv := a.Value + b.Value
	sigma := sm + sv
	chi := sigma ^ sv
	mu := chi | a.Mask | b.Mask
	return Tnum{sv &^ mu, mu}
}

// TnumSub is tnum_sub.
func TnumSub(a, b Tnum) Tnum {
	dv := a.Value - b.Value
	alpha := dv + a.Mask
	beta := dv - b.Mask
	chi := alpha ^ beta
	mu := chi | a.Mask | b.Mask
	return Tnum{dv &^ mu, mu}
}

// TnumNeg is tnum_neg.
func TnumNeg(a Tnum) Tnum { return TnumSub(Tnum{}, a) }

// TnumAnd is tnum_and.
func TnumAnd(a, b Tnum) Tnum {
	alpha := a.Value | a.Mask
	beta := b.Value | b.Mask
	v := a.Value & b.Value
	return Tnum{v, alpha & beta &^ v}
}

// TnumOr is tnum_or.
func TnumOr(a, b Tnum) Tnum {
	v := a.Value | b.Value
	mu := a.Mask | b.Mask
	return Tnum{v, mu &^ v}
}

// TnumXor is tnum_xor.
func TnumXor(a, b Tnum) Tnum {
	v := a.Value ^ b.Value
	mu := a.Mask | b.Mask
	return Tnum{v &^ mu, mu}
}

// TnumMul is tnum_mul: long multiplication over the bits of a.
func TnumMul(a, b Tnum) Tnum {
	var acc Tnum
	for a.Value != 0 || a.Mask != 0 {
		if a.Value&1 != 0 {
			// LSB of a is a certain 1.
			acc = TnumAdd(acc, b)
		} else if a.Mask&1 != 0 {
			// LSB of a is uncertain: union of the 0 and 1 cases.
			acc = TnumUnion(acc, TnumAdd(acc, b))
		}
		a = TnumRshift(a, 1)
		b = TnumLshift(b, 1)
	}
	return acc
}

// TnumOverlap is tnum_overlap: the known bits of both have the same value.
func TnumOverlap(a, b Tnum) bool {
	mu := ^a.Mask & ^b.Mask
	return a.Value&mu == b.Value&mu
}

// TnumIntersect is tnum_intersect. If a and b disagree on a known bit the
// result has a known 1 there.
func TnumIntersect(a, b Tnum) Tnum {
	v := a.Value | b.Value
	mu := a.Mask & b.Mask
	return Tnum{v &^ mu, mu}
}

// TnumUnion is tnum_union: a superset of both, optimal.
func TnumUnion(a, b Tnum) Tnum {
	v := a.Value & b.Value
	mu := (a.Value ^ b.Value) | a.Mask | b.Mask
	return Tnum{v &^ mu, mu}
}

// TnumCast is tnum_cast: truncate to size bytes.
func TnumCast(a Tnum, size uint8) Tnum {
	if size >= 8 {
		return a
	}
	m := uint64(1)<<(uint(size)*8) - 1
	return Tnum{a.Value & m, a.Mask & m}
}

// IsConst is tnum_is_const.
func (a Tnum) IsConst() bool { return a.Mask == 0 }

// EqualsConst is tnum_equals_const.
func (a Tnum) EqualsConst(b uint64) bool { return a.IsConst() && a.Value == b }

// IsUnknown is tnum_is_unknown.
func (a Tnum) IsUnknown() bool { return a.Value == 0 && a.Mask == ^uint64(0) }

// Contains reports whether the concrete value x is a member of a.
func (a Tnum) Contains(x uint64) bool { return x&^a.Mask == a.Value }

// TnumIsAligned is tnum_is_aligned. size must be a power of two (or 0).
func TnumIsAligned(a Tnum, size uint64) bool {
	if size == 0 {
		return true
	}
	return (a.Value|a.Mask)&(size-1) == 0
}

// TnumIn is tnum_in: every member of b is a member of a. As in the kernel
// it can say true for a b that is a loose range, see tnum.h.
func TnumIn(a, b Tnum) bool {
	if b.Mask&^a.Mask != 0 {
		return false
	}
	b.Value &^= a.Mask
	return a.Value == b.Value
}

// String is tnum_strn: "(value; mask)" in hex.
func (a Tnum) String() string { return fmt.Sprintf("(%#x; %#x)", a.Value, a.Mask) }

// TnumSubreg is tnum_subreg.
func TnumSubreg(a Tnum) Tnum { return TnumCast(a, 4) }

// TnumClearSubreg is tnum_clear_subreg.
func TnumClearSubreg(a Tnum) Tnum { return TnumLshift(TnumRshift(a, 32), 32) }

// TnumWithSubreg is tnum_with_subreg.
func TnumWithSubreg(reg, subreg Tnum) Tnum {
	return TnumOr(TnumClearSubreg(reg), TnumSubreg(subreg))
}

// TnumConstSubreg is tnum_const_subreg.
func TnumConstSubreg(a Tnum, value uint32) Tnum {
	return TnumWithSubreg(a, TnumConst(uint64(value)))
}

// TnumSubregIsConst is tnum_subreg_is_const.
func TnumSubregIsConst(a Tnum) bool { return TnumSubreg(a).Mask == 0 }

// TnumBswap16 is tnum_bswap16.
func TnumBswap16(a Tnum) Tnum {
	return Tnum{uint64(bits.ReverseBytes16(uint16(a.Value))), uint64(bits.ReverseBytes16(uint16(a.Mask)))}
}

// TnumBswap32 is tnum_bswap32.
func TnumBswap32(a Tnum) Tnum {
	return Tnum{uint64(bits.ReverseBytes32(uint32(a.Value))), uint64(bits.ReverseBytes32(uint32(a.Mask)))}
}

// TnumBswap64 is tnum_bswap64.
func TnumBswap64(a Tnum) Tnum {
	return Tnum{bits.ReverseBytes64(a.Value), bits.ReverseBytes64(a.Mask)}
}

// TnumStep is tnum_step: the smallest member of t larger than z, tmax if
// z >= tmax, and t.Value if z < t.Value.
func TnumStep(t Tnum, z uint64) uint64 {
	tmax := t.Value | t.Mask
	if z >= tmax {
		return tmax
	}
	if z < t.Value {
		return t.Value
	}
	// Find the smallest submask s of t.Mask greater than d = z - t.Value by
	// incrementing d within the mask: fill every non-mask position with 1
	// so +1 ripples through the gaps; carryMask also fills the positions
	// below the highest non-mask 1 in d, which would trap the carry.
	d := z - t.Value
	carryMask := uint64(1)<<uint(bits.Len64(d&^t.Mask)) - 1
	filled := d | carryMask | ^t.Mask
	inc := (filled + 1) & t.Mask
	return t.Value | inc
}
