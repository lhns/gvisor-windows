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

// Registry is the per-sandbox eBPF state: the unprivileged_bpf_disabled
// sysctl, the map and program ID spaces and the memory cap. With --ebpf it is
// Kernel.EBPF; without it a store-only one owns the IDs of the CGROUP_DEVICE
// programs (Kernel.ProgRegistry). Follows kernel/bpf/syscall.c (map_idr, prog_idr,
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
	// progs maps a program ID to the program that owns it, for
	// BPF_PROG_GET_FD_BY_ID (prog_idr). Entries go with FreeProgID.
	progs map[uint32]*Program
	// charged is the map memory charged to the cap.
	charged uint64
	limit   uint64

	// OnSkbAttachChange is called with true when the first CGROUP_SKB program
	// (ingress or egress) is attached in the sandbox and with false when the
	// last one goes, so the Sentry installs its netstack hooks only while they
	// can have an effect. Set it before the first task runs; calls are
	// serialized.
	OnSkbAttachChange func(attached bool)

	// attached counts the programs attached at each cgroup attach type in the
	// sandbox (static_branch_inc of cgroup_bpf_enabled_key): hook sites read
	// it with one atomic load. Changes go through AttachChange.
	attached [MAX_CGROUP_BPF_ATTACH_TYPE]atomicbitops.Int32
	// socketFilters counts the SO_ATTACH_BPF filters attached to sockets; they
	// need the netstack ingress hook like the cgroup-skb programs do.
	socketFilters atomicbitops.Int32
	// attachMu serializes AttachChange so the callback sees the transitions
	// in order.
	attachMu sync.Mutex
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
	delete(r.progs, id)
}

// addProg records the program that owns an allocated ID.
func (r *Registry) addProg(p *Program) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.progs == nil {
		r.progs = make(map[uint32]*Program)
	}
	r.progs[uint32(p.id)] = p
}

// ProgByID returns the program with the ID with a new reference the caller
// must drop, as bpf_prog_inc_not_zero after idr_find in
// bpf_prog_get_fd_by_id (kernel/bpf/syscall.c, Linux 6.x). A program whose
// last reference is gone is not found even before its ID is freed. The lookup
// holds r.mu, which the last DecRef also takes to free the ID.
func (r *Registry) ProgByID(id uint32) (*Program, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.progs[id]
	if p == nil || !p.tryIncRef() {
		return nil, false
	}
	return p, true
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

// Attached reports whether any program is attached at the attach type, in any
// cgroup of the sandbox. One atomic load.
func (r *Registry) Attached(at CgroupAttachType) bool {
	return r.attached[at].Load() > 0
}

// AttachChange adds delta (+1 per attach, -1 per detach or release) to the
// number of programs attached at the attach type, and calls OnSkbAttachChange
// when the total for the skb types (and socket filters) goes between zero and
// non-zero.
func (r *Registry) AttachChange(at CgroupAttachType, delta int32) {
	r.change(&r.attached[at], delta)
}

// SocketFilterChange adds delta (+1 per SO_ATTACH_BPF, -1 per detach or
// socket release) to the number of socket filters in the sandbox.
func (r *Registry) SocketFilterChange(delta int32) {
	r.change(&r.socketFilters, delta)
}

func (r *Registry) change(counter *atomicbitops.Int32, delta int32) {
	r.attachMu.Lock()
	defer r.attachMu.Unlock()
	skb := func() int32 {
		return r.attached[CGROUP_INET_INGRESS].Load() + r.attached[CGROUP_INET_EGRESS].Load() + r.socketFilters.Load()
	}
	before := skb()
	if counter.Add(delta) < 0 {
		panic("ebpf: attach count below zero")
	}
	after := skb()
	if r.OnSkbAttachChange != nil && (before == 0) != (after == 0) {
		r.OnSkbAttachChange(after != 0)
	}
}
