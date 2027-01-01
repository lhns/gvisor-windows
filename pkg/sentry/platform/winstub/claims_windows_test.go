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

//go:build windows && amd64

package winstub

import (
	"math"
	"math/rand"
	"testing"
)

// TestClaimsFixed: taken and inFixed over the keep ranges (sorted by a binary
// search, whatever order the caller gave them in) and the sites left as they are
// agree with a linear check of every range.
func TestClaimsFixed(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	for iter := 0; iter < 200; iter++ {
		var keep, left []rng
		for i, n := 0, rnd.Intn(40); i < n; i++ {
			lo := uint64(rnd.Intn(400))
			keep = append(keep, rng{lo, lo + 1 + uint64(rnd.Intn(12))})
		}
		if iter%2 == 0 { // sorted, disjoint, as keepData makes them
			keep = normFixed(keep)
		}
		orig := append([]rng(nil), keep...)
		c := claims{fixed: normFixed(keep), zhi: math.MaxInt}
		for i, n := 0, rnd.Intn(4); i < n; i++ {
			lo := uint64(rnd.Intn(400))
			left = append(left, rng{lo, lo + 2})
			c.left = append(c.left, left[i])
		}
		all := append(append([]rng(nil), orig...), left...)
		for lo := 0; lo < 420; lo++ {
			in, hit := false, false
			for _, f := range all {
				if int(f.lo) <= lo && lo < int(f.hi) {
					in = true
				}
			}
			if got := c.inFixed(lo); got != in {
				t.Fatalf("iter %d: inFixed(%d) = %v, want %v (keep %v left %v)", iter, lo, got, in, orig, left)
			}
			for n := 1; n <= 4; n++ {
				hit = false
				for _, f := range all {
					if int(f.lo) < lo+n && lo < int(f.hi) {
						hit = true
					}
				}
				if got := c.taken(lo, lo+n); got != hit {
					t.Fatalf("iter %d: taken(%d,%d) = %v, want %v (keep %v left %v)", iter, lo, lo+n, got, hit, orig, left)
				}
			}
		}
		for i, r := range orig { // (the caller's ranges are not reordered)
			if keep[i] != r {
				t.Fatalf("iter %d: keep changed", iter)
			}
		}
	}
}
