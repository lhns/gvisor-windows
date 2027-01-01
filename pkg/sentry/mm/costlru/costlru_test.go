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

package costlru

import "testing"

// TestBudget: least recently used entries go first when the costs pass the budget,
// and a Get makes an entry recent.
func TestBudget(t *testing.T) {
	c := &Cache[int, string]{Budget: 30, Max: 100}
	for i := 1; i <= 3; i++ {
		c.Put(i, "x", 10)
	}
	if _, ok := c.Get(1); !ok { // 1 is now the most recent; 2 the oldest
		t.Fatal("entry 1 missing")
	}
	if n := c.Put(4, "x", 10); n != 1 {
		t.Errorf("evicted %d, want 1", n)
	}
	for i, want := range map[int]bool{1: true, 2: false, 3: true, 4: true} {
		if _, ok := c.Get(i); ok != want {
			t.Errorf("entry %d: cached %v, want %v", i, ok, want)
		}
	}
	if c.Put(5, "big", 25); true {
		if _, b := c.Len(); b > c.Budget {
			t.Errorf("bytes %d over budget %d", b, c.Budget)
		}
	}
	if _, ok := c.Get(5); !ok {
		t.Error("entry 5 missing")
	}
}

// TestOversize: an entry above the budget is not kept and evicts nothing.
func TestOversize(t *testing.T) {
	c := &Cache[int, string]{Budget: 10, Max: 100}
	c.Put(1, "x", 10)
	c.Put(2, "x", 11)
	if _, ok := c.Get(2); ok {
		t.Error("oversize entry kept")
	}
	if _, ok := c.Get(1); !ok {
		t.Error("oversize entry evicted another")
	}
}

// TestMax: the count backstop.
func TestMax(t *testing.T) {
	c := &Cache[int, string]{Budget: 1 << 30, Max: 2}
	for i := 1; i <= 3; i++ {
		c.Put(i, "x", 1)
	}
	if n, _ := c.Len(); n != 2 {
		t.Errorf("len = %d, want 2", n)
	}
	if _, ok := c.Get(1); ok {
		t.Error("oldest entry kept")
	}
}
