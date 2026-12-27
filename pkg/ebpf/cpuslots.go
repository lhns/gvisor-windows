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
	"sync/atomic"
)

// CPUSlots is the pool of virtual-CPU tokens of ADR 0079 "Per-CPU
// semantics": a run takes one token (one compare-and-swap), so concurrent
// runs normally use different per-CPU map slots, which is Linux's guarantee
// (a program is not preempted on its CPU). Taking never blocks: when every
// token is held the run shares a slot, and that is counted.
type CPUSlots struct {
	slots []cpuSlot
	next  atomic.Uint32 // spreads the runs that share
}

// cpuSlot is padded to a cache line so runs on different slots do not
// contend.
type cpuSlot struct {
	busy atomic.Uint32
	_    [60]byte
}

// sharedSlotRuns counts the runs that found every token taken.
var sharedSlotRuns atomic.Uint64

// SharedSlotRuns returns how many runs shared a virtual-CPU slot because all
// were taken (the Sentry exposes it as a metric).
func SharedSlotRuns() uint64 { return sharedSlotRuns.Load() }

// NewCPUSlots returns a pool of n tokens (at least one): the sandbox's
// possible-CPU count.
func NewCPUSlots(n int) *CPUSlots {
	if n < 1 {
		n = 1
	}
	return &CPUSlots{slots: make([]cpuSlot, n)}
}

// acquire takes the lowest free token, or shares a slot if none is free.
func (c *CPUSlots) acquire() (slot int, shared bool) {
	for i := range c.slots {
		s := &c.slots[i]
		if s.busy.Load() == 0 && s.busy.CompareAndSwap(0, 1) {
			return i, false
		}
	}
	sharedSlotRuns.Add(1)
	return int(c.next.Add(1) % uint32(len(c.slots))), true
}

// release returns a token taken by acquire. A shared slot has none to return.
func (c *CPUSlots) release(slot int, shared bool) {
	if !shared {
		c.slots[slot].busy.Store(0)
	}
}
