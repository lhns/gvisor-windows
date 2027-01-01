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

package mm

import (
	"testing"

	"gvisor.dev/gvisor/pkg/sentry/memmap"
)

// tdOf returns text data with n ranges.
func tdOf(n int) *memmap.TextData {
	return &memmap.TextData{Ranges: make([]memmap.MappableRange, n)}
}

func keyOf(i uint64) textDataKey { return textDataKey{ino: i} }

// TestTextDataCacheNil: a nil result is not remembered.
func TestTextDataCacheNil(t *testing.T) {
	c := &textDataLRU{budget: 1 << 20, max: 10}
	c.put(keyOf(1), nil)
	if _, ok := c.get(keyOf(1)); ok || c.lru.Len() != 0 || c.bytes != 0 {
		t.Errorf("nil stored: len %d, bytes %d", c.lru.Len(), c.bytes)
	}
}

// TestTextDataCacheBudget: least recently used entries go first when the bytes held
// pass the budget, and a get makes an entry recent.
func TestTextDataCacheBudget(t *testing.T) {
	cost := textDataCost(tdOf(10))
	c := &textDataLRU{budget: 3 * cost, max: 100}
	for i := uint64(1); i <= 3; i++ {
		c.put(keyOf(i), tdOf(10))
	}
	if _, ok := c.get(keyOf(1)); !ok { // 1 is now the most recent; 2 the oldest
		t.Fatal("entry 1 missing")
	}
	c.put(keyOf(4), tdOf(10))
	for i, want := range map[uint64]bool{1: true, 2: false, 3: true, 4: true} {
		if _, ok := c.get(keyOf(i)); ok != want {
			t.Errorf("entry %d: cached %v, want %v", i, ok, want)
		}
	}
	if c.bytes != 3*cost {
		t.Errorf("bytes = %d, want %d", c.bytes, 3*cost)
	}
	// A big entry pushes out several small ones.
	c.put(keyOf(5), tdOf(25)) // 32*25+256 = 1056 > 2 entries of 576
	if c.bytes > c.budget {
		t.Errorf("bytes %d over budget %d", c.bytes, c.budget)
	}
	if _, ok := c.get(keyOf(5)); !ok {
		t.Error("entry 5 missing")
	}
}

// TestTextDataCacheOversize: an entry above the budget is not cached and evicts nothing.
func TestTextDataCacheOversize(t *testing.T) {
	c := &textDataLRU{budget: textDataCost(tdOf(10)), max: 100}
	c.put(keyOf(1), tdOf(10))
	c.put(keyOf(2), tdOf(11))
	if _, ok := c.get(keyOf(2)); ok {
		t.Error("oversize entry cached")
	}
	if _, ok := c.get(keyOf(1)); !ok {
		t.Error("oversize entry evicted another")
	}
}

// TestTextDataCacheMax: the count backstop.
func TestTextDataCacheMax(t *testing.T) {
	c := &textDataLRU{budget: 1 << 30, max: 2}
	for i := uint64(1); i <= 3; i++ {
		c.put(keyOf(i), tdOf(1))
	}
	if c.lru.Len() != 2 {
		t.Errorf("len = %d, want 2", c.lru.Len())
	}
	if _, ok := c.get(keyOf(1)); ok {
		t.Error("oldest entry kept")
	}
}
