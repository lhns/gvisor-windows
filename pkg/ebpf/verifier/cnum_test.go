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
	"testing"
)

// all8 is every cnum8: all arcs (base, size) plus the empty one.
func all8() []cnum8 {
	var out []cnum8
	for b := 0; b < 256; b++ {
		for s := 0; s < 256; s++ {
			c := cnum8{uint8(b), uint8(s)}
			// size 255 is the full circle; its canonical base is 0.
			if s == 255 && b != 0 && b != 255 {
				continue
			}
			out = append(out, c)
		}
	}
	return out
}

func set8(c cnum8) (m [256]bool) {
	for v := 0; v < 256; v++ {
		m[v] = c.contains(uint8(v))
	}
	return
}

func subset(a, b [256]bool) bool {
	for i := range a {
		if a[i] && !b[i] {
			return false
		}
	}
	return true
}

func TestCnum8Basics(t *testing.T) {
	for _, c := range all8() {
		s := set8(c)
		if c.isEmpty() {
			if s != ([256]bool{}) {
				t.Fatalf("empty %v has members", c)
			}
			continue
		}
		// umin/umax bound the members; smin/smax too (as signed).
		for v := 0; v < 256; v++ {
			if !s[v] {
				continue
			}
			if uint8(v) < c.umin() || uint8(v) > c.umax() {
				t.Fatalf("%v: %d outside [umin %d, umax %d]", c, v, c.umin(), c.umax())
			}
			if int8(v) < c.smin() || int8(v) > c.smax() {
				t.Fatalf("%v: %d outside [smin %d, smax %d]", c, int8(v), c.smin(), c.smax())
			}
		}
		// from_urange / from_srange are exact.
		lo, hi := c.umin(), c.umax()
		if !c.urangeOverflow() && cnum8FromURange(lo, hi) != c {
			t.Fatalf("from_urange(%d,%d) != %v", lo, hi, c)
		}
	}
	for lo := 0; lo < 256; lo++ {
		for hi := 0; hi < 256; hi++ {
			c := cnum8FromSRange(int8(lo), int8(hi))
			for v := 0; v < 256; v++ {
				in := int8(v) >= int8(lo) && int8(v) <= int8(hi)
				if int8(lo) <= int8(hi) && c.contains(uint8(v)) != in {
					t.Fatalf("from_srange(%d,%d) member %d = %v", int8(lo), int8(hi), int8(v), !in)
				}
			}
		}
	}
}

func TestCnum8Union(t *testing.T) {
	all := all8()
	for i := 0; i < len(all); i += 211 {
		for j := 0; j < len(all); j += 197 {
			a, b := all[i], all[j]
			u := cnum8Union(a, b)
			if !subset(set8(a), set8(u)) || !subset(set8(b), set8(u)) {
				t.Fatalf("union(%v, %v) = %v is not a superset", a, b, u)
			}
			if !cnum8IsSubset(u, a) || !cnum8IsSubset(u, b) {
				t.Fatalf("is_subset disagrees for union(%v, %v) = %v", a, b, u)
			}
		}
	}
}

func TestCnum8Intersect(t *testing.T) {
	all := all8()
	for i := 0; i < len(all); i += 211 {
		for j := 0; j < len(all); j += 197 {
			a, b := all[i], all[j]
			in := cnum8Intersect(a, b)
			sa, sb, si := set8(a), set8(b), set8(in)
			for v := 0; v < 256; v++ {
				if sa[v] && sb[v] && !si[v] {
					t.Fatalf("intersect(%v, %v) = %v drops %d", a, b, in, v)
				}
			}
			// Never larger than the smaller input when two arcs result.
			if !subset(si, sa) && !subset(si, sb) {
				t.Fatalf("intersect(%v, %v) = %v escapes both", a, b, in)
			}
		}
	}
}

func TestCnum8Arith(t *testing.T) {
	all := all8()
	for i := 0; i < len(all); i += 1999 {
		for j := 0; j < len(all); j += 1993 {
			a, b := all[i], all[j]
			sum, diff := cnum8Add(a, b), cnum8Sub(a, b)
			neg := cnum8Negate(a)
			for x := 0; x < 256; x++ {
				if !a.contains(uint8(x)) {
					continue
				}
				if !neg.contains(-uint8(x)) {
					t.Fatalf("negate(%v) = %v misses %d", a, neg, -uint8(x))
				}
				for y := 0; y < 256; y++ {
					if !b.contains(uint8(y)) {
						continue
					}
					if !sum.contains(uint8(x + y)) {
						t.Fatalf("add(%v, %v) = %v misses %d+%d", a, b, sum, x, y)
					}
					if !diff.contains(uint8(x - y)) {
						t.Fatalf("sub(%v, %v) = %v misses %d-%d", a, b, diff, x, y)
					}
				}
			}
		}
	}
}

func TestCnum64Cnum32Intersect(t *testing.T) {
	// Exhaustive on the 8-bit analogue is not possible (the function mixes
	// two widths); check soundness over a grid of arcs around 2^32 edges.
	bases := []uint64{0, 1, 0xfffffff0, 0xffffffff, 1 << 32, 1<<32 + 5, 3<<32 - 1, math.MaxUint64 - 3}
	sizes := []uint64{0, 1, 7, 0xff, 0xffffffff, 1 << 32, 1<<32 + 9, 2 << 32, math.MaxUint64 / 2}
	b32 := []cnum32{{0, 0}, {5, 3}, {0xfffffffe, 3}, {0xfffffff0, 0xfffffff}, {0, math.MaxUint32}, {7, 0xfffffff0}}
	for _, ab := range bases {
		for _, as := range sizes {
			if ab+as < ab { // keep arcs that do not wrap the 64-bit circle for enumeration
				continue
			}
			a := cnum64{ab, as}
			for _, b := range b32 {
				got := cnum64Cnum32Intersect(a, b)
				// Check the endpoints and a stride of members of a.
				step := as/512 + 1
				for k := uint64(0); k <= as; k += step {
					v := ab + k
					if b.contains(uint32(v)) && !got.contains(v) {
						t.Fatalf("intersect(%v, %v) = %v drops %#x", a, b, got, v)
					}
				}
				if b.contains(uint32(ab+as)) && !got.contains(ab+as) {
					t.Fatalf("intersect(%v, %v) = %v drops the end", a, b, got)
				}
				if !cnum64IsSubset(a, got) {
					t.Fatalf("intersect(%v, %v) = %v is not inside a", a, b, got)
				}
			}
		}
	}
}

func TestCnum64IntersectLinear(t *testing.T) {
	// {-9, -5, -1, 3, 7} are 3 mod 4.
	in := cnum64FromSRange(-10, 8)
	got := cnum64IntersectLinear(in, 3, 4)
	if got.smin() != -9 || got.smax() != 7 {
		t.Errorf("linear = [%d, %d], want [-9, 7]", got.smin(), got.smax())
	}
	if !cnum64IntersectLinear(cnum64FromSRange(1, 2), 3, 4).isEmpty() {
		t.Errorf("no member 3 mod 4 in [1,2]")
	}
	if cnum64IntersectLinear(in, 0, 1) != in {
		t.Errorf("step 1 is the identity")
	}
	if got := cnum32FromCnum64(cnum64{5, 1 << 40}); got != cnum32Unbounded {
		t.Errorf("wide cnum64 -> %v", got)
	}
	if got := cnum64Zext32(cnum32{0xfffffffe, 3}); got.umin() != 0 || got.umax() != math.MaxUint32 {
		t.Errorf("zext of a wrapping arc = %v", got)
	}
}
