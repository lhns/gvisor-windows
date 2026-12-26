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
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sync"
)

// MemoryCap is the per-sandbox cap on eBPF map memory (owner decision, ADR
// 0079).
const MemoryCap = 64 << 20

// maxID is INT_MAX: Linux allocates object IDs in [1, INT_MAX) with
// idr_alloc_cyclic.
const maxID = 1<<31 - 1

// Registry is the per-sandbox eBPF state, present only with --ebpf: the
// unprivileged_bpf_disabled sysctl, the map and program ID spaces and the
// memory cap. Follows kernel/bpf/syscall.c (map_idr, prog_idr,
// bpf_unpriv_handler) at Linux a79543c1.
//
// None of it is checkpointed (eBPF objects are not).
type Registry struct {
	// Unpriv is /proc/sys/kernel/unprivileged_bpf_disabled. Writes go through
	// SetUnpriv.
	Unpriv atomicbitops.Int32

	mu      sync.Mutex
	mapIDs  idSpace
	progIDs idSpace
	// charged is the map memory charged to the cap.
	charged uint64
	limit   uint64
}

// NewRegistry returns the state of a new sandbox: the sysctl at 2 (as kernels
// built with BPF_UNPRIV_DEFAULT_OFF) and the default cap.
func NewRegistry() *Registry {
	r := &Registry{limit: MemoryCap}
	r.Unpriv.Store(2)
	return r
}

// SetLimit changes the memory cap (tests).
func (r *Registry) SetLimit(n uint64) {
	r.mu.Lock()
	r.limit = n
	r.mu.Unlock()
}

// SetUnpriv is the write handler of unprivileged_bpf_disabled
// (bpf_unpriv_handler): CAP_SYS_ADMIN is needed (EPERM), values are 0..2
// (EINVAL), and once the value is 1 it can only be written as 1 (EPERM).
func (r *Registry) SetUnpriv(v int32, sysAdmin bool) error {
	if !sysAdmin {
		return linuxerr.EPERM
	}
	if v < 0 || v > 2 {
		return linuxerr.EINVAL
	}
	// A compare-and-swap loop so that the sticky value cannot be raced.
	for {
		old := r.Unpriv.Load()
		if old == 1 && v != 1 {
			return linuxerr.EPERM
		}
		if r.Unpriv.CompareAndSwap(old, v) {
			return nil
		}
	}
}

// Charge charges n bytes to the memory cap, or returns ENOMEM.
func (r *Registry) Charge(n uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n > r.limit || r.charged > r.limit-n {
		return linuxerr.ENOMEM
	}
	r.charged += n
	return nil
}

// Uncharge returns n bytes charged with Charge.
func (r *Registry) Uncharge(n uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n > r.charged {
		panic("ebpf: uncharge of more than was charged")
	}
	r.charged -= n
}

// Charged returns the bytes charged.
func (r *Registry) Charged() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.charged
}

// AllocMapID returns a new map ID.
func (r *Registry) AllocMapID() (uint32, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.mapIDs.alloc()
}

// FreeMapID releases a map ID.
func (r *Registry) FreeMapID(id uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.mapIDs.free(id)
}

// AllocProgID returns a new program ID.
func (r *Registry) AllocProgID() (uint32, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.progIDs.alloc()
}

// FreeProgID releases a program ID.
func (r *Registry) FreeProgID(id uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.progIDs.free(id)
}

// idSpace is idr_alloc_cyclic(idr, ptr, 1, INT_MAX): IDs go up from the last
// one handed out, skipping used ones, and wrap to 1.
type idSpace struct {
	next uint32
	used map[uint32]struct{}
}

func (s *idSpace) alloc() (uint32, error) {
	if s.used == nil {
		s.used = make(map[uint32]struct{})
	}
	if uint64(len(s.used)) >= maxID-1 {
		return 0, linuxerr.ENOSPC
	}
	id := s.next
	for {
		if id < 1 || id >= maxID {
			id = 1
		}
		if _, ok := s.used[id]; !ok {
			break
		}
		id++
	}
	s.used[id] = struct{}{}
	s.next = id + 1
	return id, nil
}

func (s *idSpace) free(id uint32) {
	delete(s.used, id)
}
