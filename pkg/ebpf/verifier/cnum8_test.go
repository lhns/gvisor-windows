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

// An 8-bit instantiation of the cnum template (the kernel's cnum_defs.h with
// T = 8), generated from the same text as cnum32 and cnum64 so that the
// operations can be checked exhaustively.

import "math"


// cnum8 is struct cnum8: an arc of the 8-bit circle, size+1 values
// starting at base (cnum_defs.h with T = 8).
type cnum8 struct {
	base, size uint8
}

var (
	cnum8Unbounded = cnum8{0, math.MaxUint8}
	cnum8Empty     = cnum8{math.MaxUint8, math.MaxUint8}
)

// cnum8Const is cnum8_const.
func cnum8Const(v uint8) cnum8 { return cnum8{v, 0} }

// cnum8FromURange is cnum8_from_urange.
func cnum8FromURange(min, max uint8) cnum8 { return cnum8{min, max - min} }

// cnum8FromSRange is cnum8_from_srange.
func cnum8FromSRange(min, max int8) cnum8 {
	size := uint8(max) - uint8(min)
	base := uint8(min)
	if size == math.MaxUint8 {
		base = 0
	}
	return cnum8{base, size}
}

// urangeOverflow is cnum8_urange_overflow: two unsigned ranges. The cnum
// must not be empty.
func (c cnum8) urangeOverflow() bool { return c.size > math.MaxUint8-c.base }

// umin is cnum8_umin (the unbounded range when it crosses math.MaxUint8/0).
func (c cnum8) umin() uint8 {
	if c.urangeOverflow() {
		return 0
	}
	return c.base
}

// umax is cnum8_umax.
func (c cnum8) umax() uint8 {
	if c.urangeOverflow() {
		return math.MaxUint8
	}
	return c.base + c.size
}

// srangeOverflow is cnum8_srange_overflow.
func (c cnum8) srangeOverflow() bool {
	return c.contains(uint8(math.MaxInt8)) && c.contains(uint8(1)<<7)
}

// smin is cnum8_smin.
func (c cnum8) smin() int8 {
	if c.srangeOverflow() {
		return math.MinInt8
	}
	return int8(c.base)
}

// smax is cnum8_smax.
func (c cnum8) smax() int8 {
	if c.srangeOverflow() {
		return math.MaxInt8
	}
	return int8(c.base + c.size)
}

func (c cnum8) isEmpty() bool { return c == cnum8Empty }

func (c cnum8) contains(v uint8) bool { return !c.isEmpty() && v-c.base <= c.size }

func (c cnum8) isConst() bool { return c.size == 0 }

func (c cnum8) normalize() cnum8 {
	if c.size == math.MaxUint8 {
		c.base = 0
	}
	return c
}

// cnum8Intersect is cnum8_intersect: when the intersection is two arcs it
// over-approximates with the smaller of a and b.
func cnum8Intersect(a, b cnum8) cnum8 {
	if a.isEmpty() || b.isEmpty() {
		return cnum8Empty
	}
	if a.base > b.base {
		a, b = b, a
	}
	// Rotate so that a.base is 0.
	dbase := b.base - a.base
	b1 := cnum8{dbase, b.size}
	if b1.urangeOverflow() {
		if b1.base <= a.size {
			if a.size <= b.size {
				return a
			}
			return b
		}
		return cnum8{a.base, minU(a.size, b1.base+b1.size)}
	} else if a.size >= b1.base {
		return cnum8{b.base, minU(a.size-dbase, b.size)}
	}
	return cnum8Empty
}

// intersectWith is cnum8_intersect_with.
func (c *cnum8) intersectWith(src cnum8) { *c = cnum8Intersect(*c, src) }

// intersectWithURange is cnum8_intersect_with_urange.
func (c *cnum8) intersectWithURange(min, max uint8) {
	c.intersectWith(cnum8FromURange(min, max))
}

// intersectWithSRange is cnum8_intersect_with_srange.
func (c *cnum8) intersectWithSRange(min, max int8) {
	c.intersectWith(cnum8FromSRange(min, max))
}

// cnum8Union is cnum8_union: a smallest arc containing both; ties go to
// the smaller base.
func cnum8Union(a, b cnum8) cnum8 {
	if a.isEmpty() {
		return b
	}
	if b.isEmpty() {
		return a
	}
	b1 := cnum8{b.base - a.base, b.size}.normalize()
	end := maxU(a.size, b1.base+b1.size)
	if b1.urangeOverflow() {
		if b1.base <= a.size {
			return cnum8{0, math.MaxUint8}
		}
		return cnum8{b.base, end - b1.base}.normalize()
	}
	ab := cnum8{a.base, end}
	if b1.base <= a.size {
		return ab.normalize()
	}
	ba := cnum8{b.base, a.size - b1.base}
	if ba.size < ab.size || (ba.size == ab.size && ba.base < ab.base) {
		ab = ba
	}
	return ab.normalize()
}

// cnum8Add is cnum8_add.
func cnum8Add(a, b cnum8) cnum8 {
	if a.isEmpty() || b.isEmpty() {
		return cnum8Empty
	}
	if a.size > math.MaxUint8-b.size {
		return cnum8{0, math.MaxUint8}
	}
	return cnum8{a.base + b.base, a.size + b.size}.normalize()
}

// cnum8Negate is cnum8_negate.
func cnum8Negate(a cnum8) cnum8 {
	if a.isEmpty() {
		return cnum8Empty
	}
	return cnum8{-(a.base + a.size), a.size}.normalize()
}

// cnum8Sub is cnum8_sub.
func cnum8Sub(a, b cnum8) cnum8 { return cnum8Add(a, cnum8Negate(b)) }

// cnum8IsSubset is cnum8_is_subset.
func cnum8IsSubset(bigger, smaller cnum8) bool {
	if smaller.isEmpty() {
		return true
	}
	if bigger.isEmpty() {
		return false
	}
	smaller.base -= bigger.base
	bigger.base = 0
	if smaller.urangeOverflow() && bigger.size < math.MaxUint8 {
		return false
	}
	return smaller.base+smaller.size <= bigger.size
}
