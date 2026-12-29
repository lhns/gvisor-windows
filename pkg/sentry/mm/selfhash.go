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

// gvisor-windows: the HMAC of a BoringCrypto module over its patched text (ADR 0084).

package mm

import (
	"sync"

	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/profkeys"
	"gvisor.dev/gvisor/pkg/usermem"
)

// A BoringCrypto module (memmap.SelfHash) compares its own HMAC with a value in its
// file when it loads. A platform that patches the code it runs makes the module
// hash differently, so after it maps the text piece that holds the module, the
// platform says what the module hashes to now (platform.ModuleHasher) and that is
// written over the file's value in this address space's private copy of the page.
//
// The mapping of the piece is done under mm.activeMu, where nothing can be written
// to the process's memory, so mapTextPieceLocked only queues a job and the callers
// that map pieces (HandleUserFault, MMap) run the queue once their locks are
// released. Cost for everything else: one atomic load per page fault and per mmap.

// selfHashPendingMax bounds the fixups waiting for a mapping.
const selfHashPendingMax = 16

type selfHashState struct {
	due        atomicbitops.Bool // jobs is not empty or being run
	pendingDue atomicbitops.Bool // pending is not empty

	// runMu is held while the jobs run: a thread that finds the queue taken by
	// another waits for it, and does not run the module's code before its hash is set.
	runMu sync.Mutex

	mu      sync.Mutex
	jobs    []selfHashJob
	pending []selfHashFix
}

// selfHashJob: the module text at text was mapped (as part of a piece).
type selfHashJob struct {
	text hostarch.AddrRange
	sh   *memmap.SelfHash
}

// selfHashFix: the sum to write at offset off of a file mapping that does not exist yet.
type selfHashFix struct {
	mappable memmap.Mappable
	off      uint64
	sum      [32]byte
}

// selfHashMapped queues the fixup of the module of sh if the piece, whose first
// byte is the Mappable offset pieceOff, holds all of its text.
//
// Preconditions: mm.activeMu is held (for reading at least).
func (mm *MemoryManager) selfHashMapped(piece hostarch.AddrRange, sh *memmap.SelfHash, pieceOff uint64) {
	if _, ok := mm.as.(platform.ModuleHasher); !ok {
		return
	}
	if sh.TextOff < pieceOff || sh.TextOff+sh.TextLen > pieceOff+uint64(piece.Length()) {
		return
	}
	start := piece.Start + hostarch.Addr(sh.TextOff-pieceOff)
	s := &mm.selfHash
	s.mu.Lock()
	s.jobs = append(s.jobs, selfHashJob{hostarch.AddrRange{Start: start, End: start + hostarch.Addr(sh.TextLen)}, sh})
	s.due.Store(true)
	s.mu.Unlock()
}

// fixSelfHashes runs the queued jobs. The caller holds no mm lock.
func (mm *MemoryManager) fixSelfHashes(ctx context.Context) {
	s := &mm.selfHash
	if !s.due.Load() {
		return
	}
	s.runMu.Lock()
	defer s.runMu.Unlock()
	for {
		s.mu.Lock()
		if len(s.jobs) == 0 {
			s.due.Store(false)
			s.mu.Unlock()
			return
		}
		j := s.jobs[0]
		s.jobs = s.jobs[1:]
		s.mu.Unlock()
		mm.fixSelfHash(ctx, j)
	}
}

func (mm *MemoryManager) fixSelfHash(ctx context.Context, j selfHashJob) {
	mm.activeMu.RLock()
	hasher, _ := mm.as.(platform.ModuleHasher)
	mm.activeMu.RUnlock()
	if hasher == nil {
		return
	}
	sum, patched, err := hasher.PatchedModuleHMAC(j.text, j.sh.Rodata, j.sh.Sum)
	if err != nil {
		ctx.Warningf("mm: the HMAC of the module patched at %v: %v", j.text, err)
		return
	}
	if !patched {
		return
	}
	mm.mappingMu.RLock()
	vseg := mm.vmas.LowerBoundSegment(j.text.Start)
	if !vseg.Ok() || vseg.Start() > j.text.Start || vseg.ValuePtr().mappable == nil {
		mm.mappingMu.RUnlock()
		return // (unmapped since)
	}
	mp := vseg.ValuePtr().mappable
	addr, ok := mm.fileAddrLocked(mp, j.sh.HashOff, uint64(len(sum)))
	mm.mappingMu.RUnlock()
	if !ok {
		mm.addSelfHashFix(selfHashFix{mp, j.sh.HashOff, sum})
		return
	}
	mm.writeSelfHash(ctx, addr, sum)
}

// fixPendingSelfHashes writes the fixups whose file mapping exists now. The caller
// holds no mm lock.
func (mm *MemoryManager) fixPendingSelfHashes(ctx context.Context) {
	s := &mm.selfHash
	if !s.pendingDue.Load() {
		return
	}
	s.mu.Lock()
	fixes := s.pending
	s.pending = nil
	s.pendingDue.Store(false)
	s.mu.Unlock()
	for _, f := range fixes {
		mm.mappingMu.RLock()
		addr, ok := mm.fileAddrLocked(f.mappable, f.off, uint64(len(f.sum)))
		mm.mappingMu.RUnlock()
		if ok {
			mm.writeSelfHash(ctx, addr, f.sum)
		} else {
			mm.addSelfHashFix(f)
		}
	}
}

func (mm *MemoryManager) addSelfHashFix(f selfHashFix) {
	s := &mm.selfHash
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.pending {
		if s.pending[i].mappable == f.mappable && s.pending[i].off == f.off {
			s.pending[i] = f
			return
		}
	}
	if len(s.pending) < selfHashPendingMax {
		s.pending = append(s.pending, f)
		s.pendingDue.Store(true)
	}
}

// fileAddrLocked returns the address where n bytes at offset off of the Mappable mp
// are mapped privately, in one vma.
//
// +checklocksread:mm.mappingMu
func (mm *MemoryManager) fileAddrLocked(mp memmap.Mappable, off, n uint64) (hostarch.Addr, bool) {
	for vseg := mm.vmas.FirstSegment(); vseg.Ok(); vseg = vseg.NextSegment() {
		v := vseg.ValuePtr()
		if v.mappable != mp || !v.private || v.off > off || off+n > v.off+uint64(vseg.Range().Length()) {
			continue
		}
		return vseg.Start() + hostarch.Addr(off-v.off), true
	}
	return 0, false
}

// writeSelfHash puts sum at addr as ptrace's POKEDATA would: the page becomes
// this address space's private copy of the file's.
func (mm *MemoryManager) writeSelfHash(ctx context.Context, addr hostarch.Addr, sum [32]byte) {
	opts := usermem.IOOpts{IgnorePermissions: true}
	var cur [32]byte
	if n, err := mm.CopyIn(ctx, addr, cur[:], opts); err == nil && n == len(cur) && cur == sum {
		return // (a forked child has it)
	}
	if _, err := mm.CopyOut(ctx, addr, sum[:], opts); err != nil {
		ctx.Warningf("mm: writing the module HMAC at %v: %v", addr, err)
		return
	}
	if profkeys.On {
		profkeys.Count("mm selfhash: module HMAC written", 0)
	}
}
