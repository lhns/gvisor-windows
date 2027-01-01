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

// Package costlru is a least-recently-used cache bounded by the sum of its
// entries' costs (gvisor-windows: mm's text data cache, ADR 0086).
package costlru

import (
	"container/list"
	"sync"
)

// Cache maps K to V. Entries leave least recently used first while the costs
// held pass Budget or the entries pass Max. The zero Cache is not usable: set
// Budget and Max.
type Cache[K comparable, V any] struct {
	Budget int64 // bound on the sum of the costs of the entries
	Max    int   // bound on the number of entries

	mu    sync.Mutex
	m     map[K]*list.Element
	lru   list.List // of *entry[K, V], most recent first
	bytes int64
}

type entry[K comparable, V any] struct {
	key  K
	v    V
	cost int64
}

// Get returns the value of k and makes it the most recent.
func (c *Cache[K, V]) Get(k K) (v V, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[k]
	if !ok {
		return v, false
	}
	c.lru.MoveToFront(e)
	return e.Value.(*entry[K, V]).v, true
}

// Put remembers v for k at the given cost and returns how many entries it
// evicted. An entry that costs more than the budget is not kept; a key already
// present only becomes the most recent.
func (c *Cache[K, V]) Put(k K, v V, cost int64) (evicted int) {
	if cost > c.Budget {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[K]*list.Element{}
	}
	if e, ok := c.m[k]; ok {
		c.lru.MoveToFront(e)
		return 0
	}
	c.m[k] = c.lru.PushFront(&entry[K, V]{k, v, cost})
	c.bytes += cost
	for c.bytes > c.Budget || c.lru.Len() > c.Max {
		old := c.lru.Back()
		ent := old.Value.(*entry[K, V])
		c.lru.Remove(old)
		delete(c.m, ent.key)
		c.bytes -= ent.cost
		evicted++
	}
	return evicted
}

// Len returns the number of entries and the sum of their costs.
func (c *Cache[K, V]) Len() (n int, bytes int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Len(), c.bytes
}
