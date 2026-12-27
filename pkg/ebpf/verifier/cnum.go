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

// Circular numbers. Port of include/linux/cnum.h, kernel/bpf/cnum_defs.h and
// kernel/bpf/cnum.c at Linux a79543c1. The 32 and 64-bit versions are the
// kernel's two instantiations of cnum_defs.h (T = 32, 64) and are textually
// the same code.
//
// A cnum is an arc on the circle of 2^N values drawn clockwise from base,
// size+1 values long. Signed and unsigned ranges are both views of it.

import "math"

func minU[T uint8 | uint32 | uint64](a, b T) T {
	if a < b {
		return a
	}
	return b
}

func maxU[T uint8 | uint32 | uint64](a, b T) T {
	if a > b {
		return a
	}
	return b
}

// cnum64 is struct cnum64: an arc of the 64-bit circle, size+1 values
// starting at base (cnum_defs.h with T = 64).
type cnum64 struct {
	base, size uint64
}

var (
	cnum64Unbounded = cnum64{0, math.MaxUint64}
	cnum64Empty     = cnum64{math.MaxUint64, math.MaxUint64}
)

// cnum64Const is cnum64_const.
func cnum64Const(v uint64) cnum64 { return cnum64{v, 0} }

// cnum64FromURange is cnum64_from_urange.
func cnum64FromURange(min, max uint64) cnum64 { return cnum64{min, max - min} }

// cnum64FromSRange is cnum64_from_srange.
func cnum64FromSRange(min, max int64) cnum64 {
	size := uint64(max) - uint64(min)
	base := uint64(min)
	if size == math.MaxUint64 {
		base = 0
	}
	return cnum64{base, size}
}

// urangeOverflow is cnum64_urange_overflow: two unsigned ranges. The cnum
// must not be empty.
func (c cnum64) urangeOverflow() bool { return c.size > math.MaxUint64-c.base }

// umin is cnum64_umin (the unbounded range when it crosses math.MaxUint64/0).
func (c cnum64) umin() uint64 {
	if c.urangeOverflow() {
		return 0
	}
	return c.base
}

// umax is cnum64_umax.
func (c cnum64) umax() uint64 {
	if c.urangeOverflow() {
		return math.MaxUint64
	}
	return c.base + c.size
}

// srangeOverflow is cnum64_srange_overflow.
func (c cnum64) srangeOverflow() bool {
	return c.contains(uint64(math.MaxInt64)) && c.contains(uint64(1)<<63)
}

// smin is cnum64_smin.
func (c cnum64) smin() int64 {
	if c.srangeOverflow() {
		return math.MinInt64
	}
	return int64(c.base)
}

// smax is cnum64_smax.
func (c cnum64) smax() int64 {
	if c.srangeOverflow() {
		return math.MaxInt64
	}
	return int64(c.base + c.size)
}

func (c cnum64) isEmpty() bool { return c == cnum64Empty }

func (c cnum64) contains(v uint64) bool { return !c.isEmpty() && v-c.base <= c.size }

func (c cnum64) isConst() bool { return c.size == 0 }

func (c cnum64) normalize() cnum64 {
	if c.size == math.MaxUint64 {
		c.base = 0
	}
	return c
}

// cnum64Intersect is cnum64_intersect: when the intersection is two arcs it
// over-approximates with the smaller of a and b.
func cnum64Intersect(a, b cnum64) cnum64 {
	if a.isEmpty() || b.isEmpty() {
		return cnum64Empty
	}
	if a.base > b.base {
		a, b = b, a
	}
	// Rotate so that a.base is 0.
	dbase := b.base - a.base
	b1 := cnum64{dbase, b.size}
	if b1.urangeOverflow() {
		if b1.base <= a.size {
			if a.size <= b.size {
				return a
			}
			return b
		}
		return cnum64{a.base, minU(a.size, b1.base+b1.size)}
	} else if a.size >= b1.base {
		return cnum64{b.base, minU(a.size-dbase, b.size)}
	}
	return cnum64Empty
}

// intersectWith is cnum64_intersect_with.
func (c *cnum64) intersectWith(src cnum64) { *c = cnum64Intersect(*c, src) }

// intersectWithURange is cnum64_intersect_with_urange.
func (c *cnum64) intersectWithURange(min, max uint64) {
	c.intersectWith(cnum64FromURange(min, max))
}

// intersectWithSRange is cnum64_intersect_with_srange.
func (c *cnum64) intersectWithSRange(min, max int64) {
	c.intersectWith(cnum64FromSRange(min, max))
}

// cnum64Union is cnum64_union: a smallest arc containing both; ties go to
// the smaller base.
func cnum64Union(a, b cnum64) cnum64 {
	if a.isEmpty() {
		return b
	}
	if b.isEmpty() {
		return a
	}
	b1 := cnum64{b.base - a.base, b.size}.normalize()
	end := maxU(a.size, b1.base+b1.size)
	if b1.urangeOverflow() {
		if b1.base <= a.size {
			return cnum64{0, math.MaxUint64}
		}
		return cnum64{b.base, end - b1.base}.normalize()
	}
	ab := cnum64{a.base, end}
	if b1.base <= a.size {
		return ab.normalize()
	}
	ba := cnum64{b.base, a.size - b1.base}
	if ba.size < ab.size || (ba.size == ab.size && ba.base < ab.base) {
		ab = ba
	}
	return ab.normalize()
}

// cnum64Add is cnum64_add.
func cnum64Add(a, b cnum64) cnum64 {
	if a.isEmpty() || b.isEmpty() {
		return cnum64Empty
	}
	if a.size > math.MaxUint64-b.size {
		return cnum64{0, math.MaxUint64}
	}
	return cnum64{a.base + b.base, a.size + b.size}.normalize()
}

// cnum64Negate is cnum64_negate.
func cnum64Negate(a cnum64) cnum64 {
	if a.isEmpty() {
		return cnum64Empty
	}
	return cnum64{-(a.base + a.size), a.size}.normalize()
}

// cnum64Sub is cnum64_sub.
func cnum64Sub(a, b cnum64) cnum64 { return cnum64Add(a, cnum64Negate(b)) }

// cnum64IsSubset is cnum64_is_subset.
func cnum64IsSubset(bigger, smaller cnum64) bool {
	if smaller.isEmpty() {
		return true
	}
	if bigger.isEmpty() {
		return false
	}
	smaller.base -= bigger.base
	bigger.base = 0
	if smaller.urangeOverflow() && bigger.size < math.MaxUint64 {
		return false
	}
	return smaller.base+smaller.size <= bigger.size
}

// cnum32 is struct cnum32: an arc of the 32-bit circle, size+1 values
// starting at base (cnum_defs.h with T = 32).
type cnum32 struct {
	base, size uint32
}

var (
	cnum32Unbounded = cnum32{0, math.MaxUint32}
	cnum32Empty     = cnum32{math.MaxUint32, math.MaxUint32}
)

// cnum32Const is cnum32_const.
func cnum32Const(v uint32) cnum32 { return cnum32{v, 0} }

// cnum32FromURange is cnum32_from_urange.
func cnum32FromURange(min, max uint32) cnum32 { return cnum32{min, max - min} }

// cnum32FromSRange is cnum32_from_srange.
func cnum32FromSRange(min, max int32) cnum32 {
	size := uint32(max) - uint32(min)
	base := uint32(min)
	if size == math.MaxUint32 {
		base = 0
	}
	return cnum32{base, size}
}

// urangeOverflow is cnum32_urange_overflow: two unsigned ranges. The cnum
// must not be empty.
func (c cnum32) urangeOverflow() bool { return c.size > math.MaxUint32-c.base }

// umin is cnum32_umin (the unbounded range when it crosses math.MaxUint32/0).
func (c cnum32) umin() uint32 {
	if c.urangeOverflow() {
		return 0
	}
	return c.base
}

// umax is cnum32_umax.
func (c cnum32) umax() uint32 {
	if c.urangeOverflow() {
		return math.MaxUint32
	}
	return c.base + c.size
}

// srangeOverflow is cnum32_srange_overflow.
func (c cnum32) srangeOverflow() bool {
	return c.contains(uint32(math.MaxInt32)) && c.contains(uint32(1)<<31)
}

// smin is cnum32_smin.
func (c cnum32) smin() int32 {
	if c.srangeOverflow() {
		return math.MinInt32
	}
	return int32(c.base)
}

// smax is cnum32_smax.
func (c cnum32) smax() int32 {
	if c.srangeOverflow() {
		return math.MaxInt32
	}
	return int32(c.base + c.size)
}

func (c cnum32) isEmpty() bool { return c == cnum32Empty }

func (c cnum32) contains(v uint32) bool { return !c.isEmpty() && v-c.base <= c.size }

func (c cnum32) isConst() bool { return c.size == 0 }

func (c cnum32) normalize() cnum32 {
	if c.size == math.MaxUint32 {
		c.base = 0
	}
	return c
}

// cnum32Intersect is cnum32_intersect: when the intersection is two arcs it
// over-approximates with the smaller of a and b.
func cnum32Intersect(a, b cnum32) cnum32 {
	if a.isEmpty() || b.isEmpty() {
		return cnum32Empty
	}
	if a.base > b.base {
		a, b = b, a
	}
	// Rotate so that a.base is 0.
	dbase := b.base - a.base
	b1 := cnum32{dbase, b.size}
	if b1.urangeOverflow() {
		if b1.base <= a.size {
			if a.size <= b.size {
				return a
			}
			return b
		}
		return cnum32{a.base, minU(a.size, b1.base+b1.size)}
	} else if a.size >= b1.base {
		return cnum32{b.base, minU(a.size-dbase, b.size)}
	}
	return cnum32Empty
}

// intersectWith is cnum32_intersect_with.
func (c *cnum32) intersectWith(src cnum32) { *c = cnum32Intersect(*c, src) }

// intersectWithURange is cnum32_intersect_with_urange.
func (c *cnum32) intersectWithURange(min, max uint32) {
	c.intersectWith(cnum32FromURange(min, max))
}

// intersectWithSRange is cnum32_intersect_with_srange.
func (c *cnum32) intersectWithSRange(min, max int32) {
	c.intersectWith(cnum32FromSRange(min, max))
}

// cnum32Union is cnum32_union: a smallest arc containing both; ties go to
// the smaller base.
func cnum32Union(a, b cnum32) cnum32 {
	if a.isEmpty() {
		return b
	}
	if b.isEmpty() {
		return a
	}
	b1 := cnum32{b.base - a.base, b.size}.normalize()
	end := maxU(a.size, b1.base+b1.size)
	if b1.urangeOverflow() {
		if b1.base <= a.size {
			return cnum32{0, math.MaxUint32}
		}
		return cnum32{b.base, end - b1.base}.normalize()
	}
	ab := cnum32{a.base, end}
	if b1.base <= a.size {
		return ab.normalize()
	}
	ba := cnum32{b.base, a.size - b1.base}
	if ba.size < ab.size || (ba.size == ab.size && ba.base < ab.base) {
		ab = ba
	}
	return ab.normalize()
}

// cnum32Add is cnum32_add.
func cnum32Add(a, b cnum32) cnum32 {
	if a.isEmpty() || b.isEmpty() {
		return cnum32Empty
	}
	if a.size > math.MaxUint32-b.size {
		return cnum32{0, math.MaxUint32}
	}
	return cnum32{a.base + b.base, a.size + b.size}.normalize()
}

// cnum32Negate is cnum32_negate.
func cnum32Negate(a cnum32) cnum32 {
	if a.isEmpty() {
		return cnum32Empty
	}
	return cnum32{-(a.base + a.size), a.size}.normalize()
}

// cnum32Sub is cnum32_sub.
func cnum32Sub(a, b cnum32) cnum32 { return cnum32Add(a, cnum32Negate(b)) }

// cnum32IsSubset is cnum32_is_subset.
func cnum32IsSubset(bigger, smaller cnum32) bool {
	if smaller.isEmpty() {
		return true
	}
	if bigger.isEmpty() {
		return false
	}
	smaller.base -= bigger.base
	bigger.base = 0
	if smaller.urangeOverflow() && bigger.size < math.MaxUint32 {
		return false
	}
	return smaller.base+smaller.size <= bigger.size
}

// cnum32FromCnum64 is cnum32_from_cnum64.
func cnum32FromCnum64(c cnum64) cnum32 {
	if c.isEmpty() {
		return cnum32Empty
	}
	if c.size >= math.MaxUint32 {
		return cnum32{0, math.MaxUint32}
	}
	return cnum32{uint32(c.base), uint32(c.size)}
}

// cnum64Zext32 is cnum64_zext32: the zero extension of each value. An arc
// that crosses U32_MAX/0 gives [0, U32_MAX].
func cnum64Zext32(c cnum32) cnum64 {
	if c.isEmpty() {
		return cnum64Empty
	}
	return cnum64FromURange(uint64(c.umin()), uint64(c.umax()))
}

// cnum64Cnum32Intersect is cnum64_cnum32_intersect: the tightest arc t
// inside a such that every v in t has (u32)v in b.
func cnum64Cnum32Intersect(a cnum64, b cnum32) cnum64 {
	// Rotate the circles so that a starts at a u32 boundary; b1 is b in
	// this frame.
	b1 := cnum32{b.base - uint32(a.base), b.size}
	t := a
	if a.isEmpty() || b.isEmpty() {
		return cnum64Empty
	}
	if b1.urangeOverflow() {
		b1Max := b1.base + b1.size // overflow is fine and necessary
		if uint32(a.size) > b1Max && uint32(a.size) < b1.base {
			d := uint64(uint32(a.size) - b1Max)
			t.size -= d
		}
		return t
	}
	if t.size < uint64(b1.base) {
		return cnum64Empty
	}
	t.base += uint64(b1.base)
	t.size -= uint64(b1.base)
	b1Max := uint64(b1.base) + uint64(b1.size)
	var d uint64
	if uint64(uint32(a.size)) < uint64(b1.base) {
		d = uint64(uint32(a.size)) + (1<<32 - b1Max)
	} else if uint64(uint32(a.size)) >= b1Max {
		d = uint64(uint32(a.size)) - b1Max
	}
	if t.size < d {
		return cnum64Empty
	}
	t.size -= d
	return t
}

// imod is imod() of bpf_verifier.h: v modulo step, in [0, step).
func imod(v int64, step uint16) uint16 {
	r := v % int64(step)
	if r < 0 {
		r += int64(step)
	}
	return uint16(r)
}

// cnum64IntersectLinear is cnum64_intersect_linear: in intersected with the
// integers base + step*k (as signed values).
func cnum64IntersectLinear(in cnum64, base, step uint16) cnum64 {
	if step <= 1 || in.isEmpty() || in.srangeOverflow() {
		return in
	}
	smin, smax := in.smin(), in.smax()
	// Round smin up to the next value congruent to base modulo step.
	d := imod(int64(base)-int64(imod(smin, step)), step)
	if uint64(smax)-uint64(smin) < uint64(d) {
		return cnum64Empty
	}
	lo := smin + int64(d)
	// Round smax down to the previous value congruent to base.
	d = imod(int64(imod(smax, step))-int64(base), step)
	hi := smax - int64(d)
	return cnum64FromSRange(lo, hi)
}
