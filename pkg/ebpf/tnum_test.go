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
	"math/bits"
	"testing"
)

// members enumerates the concrete values a tnum over 4 bits stands for.
func members(t Tnum) []uint64 {
	var out []uint64
	for x := uint64(0); x < 16; x++ {
		if t.Contains(x) {
			out = append(out, x)
		}
	}
	return out
}

// small4 returns every well-formed tnum whose value and mask fit in 4 bits.
func small4() []Tnum {
	var out []Tnum
	for v := uint64(0); v < 16; v++ {
		for m := uint64(0); m < 16; m++ {
			if v&m == 0 {
				out = append(out, Tnum{v, m})
			}
		}
	}
	return out
}

// TestTnumBinarySound checks that each binary operation's result contains the
// result of the concrete operation for every pair of members.
func TestTnumBinarySound(t *testing.T) {
	ops := []struct {
		name string
		abs  func(a, b Tnum) Tnum
		conc func(x, y uint64) uint64
	}{
		{"add", TnumAdd, func(x, y uint64) uint64 { return x + y }},
		{"sub", TnumSub, func(x, y uint64) uint64 { return x - y }},
		{"mul", TnumMul, func(x, y uint64) uint64 { return x * y }},
		{"and", TnumAnd, func(x, y uint64) uint64 { return x & y }},
		{"or", TnumOr, func(x, y uint64) uint64 { return x | y }},
		{"xor", TnumXor, func(x, y uint64) uint64 { return x ^ y }},
	}
	for _, op := range ops {
		for _, a := range small4() {
			for _, b := range small4() {
				r := op.abs(a, b)
				if r.Value&r.Mask != 0 {
					t.Fatalf("%s(%v, %v) = %v: value and mask overlap", op.name, a, b, r)
				}
				for _, x := range members(a) {
					for _, y := range members(b) {
						if z := op.conc(x, y); !r.Contains(z) {
							t.Fatalf("%s(%v, %v) = %v does not contain %d %s %d = %d", op.name, a, b, r, x, op.name, y, z)
						}
					}
				}
			}
		}
	}
}

func TestTnumShiftsSound(t *testing.T) {
	for _, a := range small4() {
		for s := uint8(0); s < 8; s++ {
			l, r := TnumLshift(a, s), TnumRshift(a, s)
			ar := TnumArshift(a, s, 64)
			for _, x := range members(a) {
				if !l.Contains(x << s) {
					t.Fatalf("lshift(%v, %d) = %v misses %d", a, s, l, x<<s)
				}
				if !r.Contains(x >> s) {
					t.Fatalf("rshift(%v, %d) = %v misses %d", a, s, r, x>>s)
				}
				if !ar.Contains(uint64(int64(x) >> s)) {
					t.Fatalf("arshift(%v, %d) = %v misses %d", a, s, ar, int64(x)>>s)
				}
			}
		}
	}
	// 32-bit arithmetic shift works on the sign of bit 31 and zero-extends.
	a := TnumConst(0x80000000)
	if got := TnumArshift(a, 4, 32); got != TnumConst(0xf8000000) {
		t.Errorf("arshift32 = %v, want const 0xf8000000", got)
	}
	if got := TnumArshift(TnumConst(0x8000000000000000), 4, 64); got != TnumConst(0xf800000000000000) {
		t.Errorf("arshift64 = %v", got)
	}
}

func TestTnumNeg(t *testing.T) {
	for _, a := range small4() {
		n := TnumNeg(a)
		for _, x := range members(a) {
			if !n.Contains(-x) {
				t.Fatalf("neg(%v) = %v misses %d", a, n, -x)
			}
		}
	}
}

func TestTnumRange(t *testing.T) {
	cases := []struct {
		min, max uint64
		want     Tnum
	}{
		{0, 0, Tnum{0, 0}},
		{5, 5, Tnum{5, 0}},
		{0, 2, Tnum{0, 3}}, // {0, 1, 2, 3}
		{4, 7, Tnum{4, 3}},
		{0, ^uint64(0), TnumUnknown},
		{0, 1 << 63, TnumUnknown}, // bits > 63 special case
		{1 << 63, ^uint64(0), Tnum{1 << 63, 1<<63 - 1}},
		{0, 1<<63 - 1, Tnum{0, 1<<63 - 1}},
	}
	for _, c := range cases {
		if got := TnumRange(c.min, c.max); got != c.want {
			t.Errorf("TnumRange(%#x, %#x) = %v, want %v", c.min, c.max, got, c.want)
		}
	}
}

func TestTnumLattice(t *testing.T) {
	for _, a := range small4() {
		for _, b := range small4() {
			u := TnumUnion(a, b)
			for _, x := range append(members(a), members(b)...) {
				if !u.Contains(x) {
					t.Fatalf("union(%v, %v) = %v misses %d", a, b, u, x)
				}
			}
			// Intersect keeps every common member.
			in := TnumIntersect(a, b)
			for _, x := range members(a) {
				if b.Contains(x) && !in.Contains(x) {
					t.Fatalf("intersect(%v, %v) = %v drops %d", a, b, in, x)
				}
			}
			// Overlap is true iff some concrete value is in both.
			common := false
			for _, x := range members(a) {
				common = common || b.Contains(x)
			}
			if got := TnumOverlap(a, b); got != common {
				t.Fatalf("overlap(%v, %v) = %v, want %v", a, b, got, common)
			}
			// TnumIn(a, b): b's possible values all fit in a.
			want := true
			for _, y := range members(b) {
				want = want && a.Contains(y)
			}
			if got := TnumIn(a, b); got != want {
				t.Fatalf("in(%v, %v) = %v, want %v", a, b, got, want)
			}
		}
	}
}

func TestTnumCastAndSubreg(t *testing.T) {
	a := Tnum{0xaabbccdd11223344, 0x00ff00ff00ff00ff &^ 0xaabbccdd11223344}
	if got := TnumCast(a, 4); got.Value != a.Value&0xffffffff || got.Mask != a.Mask&0xffffffff {
		t.Errorf("cast4 = %v", got)
	}
	if got := TnumCast(a, 1); got.Value>>8 != 0 || got.Mask>>8 != 0 {
		t.Errorf("cast1 = %v", got)
	}
	if got := TnumSubreg(a); got != TnumCast(a, 4) {
		t.Errorf("subreg = %v", got)
	}
	if got := TnumClearSubreg(a); got.Value != a.Value&^0xffffffff || got.Mask != a.Mask&^0xffffffff {
		t.Errorf("clear subreg = %v", got)
	}
	if got := TnumConstSubreg(a, 0x55); got.Value != a.Value&^0xffffffff|0x55 || got.Mask != a.Mask&^0xffffffff {
		t.Errorf("const subreg = %v", got)
	}
	if !TnumSubregIsConst(Tnum{0xdead00000000beef & ^uint64(0xffff0000), 0xffff0000 << 16}) {
		t.Errorf("subreg const expected")
	}
}

func TestTnumAligned(t *testing.T) {
	cases := []struct {
		a    Tnum
		size uint64
		want bool
	}{
		{Tnum{8, 0}, 8, true},
		{Tnum{4, 0}, 8, false},
		{Tnum{0, 0xf8}, 8, true},
		{Tnum{0, 0x4}, 8, false},
		{Tnum{3, 0}, 0, true},
	}
	for _, c := range cases {
		if got := TnumIsAligned(c.a, c.size); got != c.want {
			t.Errorf("aligned(%v, %d) = %v, want %v", c.a, c.size, got, c.want)
		}
	}
}

func TestTnumBswap(t *testing.T) {
	a := Tnum{0x0102, 0x0300 &^ 0x0102}
	if got := TnumBswap16(a); got.Value != 0x0201 || got.Mask != uint64(bits.ReverseBytes16(uint16(a.Mask))) {
		t.Errorf("bswap16 = %v", got)
	}
	if got := TnumBswap32(TnumConst(0x11223344)); got != TnumConst(0x44332211) {
		t.Errorf("bswap32 = %v", got)
	}
	if got := TnumBswap64(TnumConst(0x1122334455667788)); got != TnumConst(0x8877665544332211) {
		t.Errorf("bswap64 = %v", got)
	}
}

// TestTnumStep checks the smallest member greater than z against brute force.
func TestTnumStep(t *testing.T) {
	for _, a := range small4() {
		tmax := a.Value | a.Mask
		for z := a.Value; z <= tmax && z < 16; z++ {
			want := tmax
			for x := z + 1; x <= tmax; x++ {
				if a.Contains(x) {
					want = x
					break
				}
			}
			if got := TnumStep(a, z); got != want {
				t.Fatalf("step(%v, %d) = %d, want %d", a, z, got, want)
			}
		}
	}
	// Outside [value, max] it clamps.
	a := Tnum{4, 3}
	if got := TnumStep(a, 100); got != 7 {
		t.Errorf("step above max = %d", got)
	}
	if got := TnumStep(a, 1); got != 4 {
		t.Errorf("step below min = %d", got)
	}
	// The kernel's example: t = x11100x0, z = 241 -> 242.
	if got := TnumStep(Tnum{0x70, 0x82}, 0xf1); got != 0xf2 {
		t.Errorf("step example = %#x, want 0xf2", got)
	}
}

func TestTnumString(t *testing.T) {
	if got := (Tnum{0x10, 0x3}).String(); got != "(0x10; 0x3)" {
		t.Errorf("String = %q", got)
	}
	if !TnumUnknown.IsUnknown() || TnumConst(3).IsUnknown() {
		t.Errorf("IsUnknown")
	}
	if !TnumConst(3).IsConst() || !TnumConst(3).EqualsConst(3) || TnumConst(3).EqualsConst(4) {
		t.Errorf("IsConst/EqualsConst")
	}
}
