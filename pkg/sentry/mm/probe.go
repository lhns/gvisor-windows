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

// (probe only, never merged) The nullcall probe: a ring of the last memory
// syscalls of each address space and a description of the mappings at an
// address.

import (
	"bytes"
	"fmt"
	"sync"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
)

// ProbeOp is one recorded syscall: what it touched is [Lo, Hi) (and [Lo2,
// Hi2) for mremap's destination), Text says what it was.
type ProbeOp struct {
	Seq      uint64
	Lo, Hi   uint64
	Lo2, Hi2 uint64
	Text     string
}

const probeRingLen = 4096

type probeRing struct {
	ops [probeRingLen]ProbeOp
	n   uint64
}

var probeMu sync.Mutex

// ProbeRecord appends op to mm's ring.
func (mm *MemoryManager) ProbeRecord(op ProbeOp) {
	probeMu.Lock()
	if mm.probeOps == nil {
		mm.probeOps = new(probeRing)
	}
	r := mm.probeOps
	op.Seq = r.n
	r.ops[r.n%probeRingLen] = op
	r.n++
	probeMu.Unlock()
}

// ProbeOpsOverlapping returns the recorded ops that touched [lo, hi), oldest
// first, the last max of them, and the number of ops recorded in all.
func (mm *MemoryManager) ProbeOpsOverlapping(lo, hi uint64, max int) ([]ProbeOp, uint64) {
	probeMu.Lock()
	defer probeMu.Unlock()
	r := mm.probeOps
	if r == nil {
		return nil, 0
	}
	var out []ProbeOp
	start := uint64(0)
	if r.n > probeRingLen {
		start = r.n - probeRingLen
	}
	for i := start; i < r.n; i++ {
		op := r.ops[i%probeRingLen]
		if (op.Lo < hi && lo < op.Hi) || (op.Lo2 < hi && lo < op.Hi2) {
			out = append(out, op)
		}
	}
	if len(out) > max {
		out = out[len(out)-max:]
	}
	return out, r.n
}

// ProbeDescribe returns the maps line of the vma at addr (and its range), and the
// pma at addr with its file, offset and COW state.
func (mm *MemoryManager) ProbeDescribe(ctx context.Context, addr hostarch.Addr) (vmaLine string, lo, hi hostarch.Addr, pmaLine string) {
	mm.mappingMu.RLock()
	if vseg := mm.vmas.FindSegment(addr); vseg.Ok() {
		vmaLine = string(bytes.TrimSpace(mm.vmaMapsEntryLocked(ctx, vseg)))
		lo, hi = vseg.Start(), vseg.End()
		v := vseg.ValuePtr()
		vmaLine += fmt.Sprintf(" [private %v growsDown %v effective %v max %v mappable %T]", v.private, v.growsDown, v.effectivePerms, v.maxPerms, v.mappable)
	} else {
		vmaLine = "no vma"
	}
	mm.mappingMu.RUnlock()
	mm.activeMu.RLock()
	if pseg := mm.pmas.FindSegment(addr); pseg.Ok() {
		p := pseg.ValuePtr()
		pmaLine = fmt.Sprintf("%s [file %T off %#x at addr %#x, needCOW %v private %v translate %v]", bytes.TrimSpace(pseg.debugStringEntryLocked()), p.file, p.off+uint64(addr.RoundDown()-pseg.Start()), addr.RoundDown(), p.needCOW, p.private, p.translatePerms)
	} else {
		pmaLine = "no pma"
	}
	mm.activeMu.RUnlock()
	return
}

// ProbeMaps returns the maps lines of the vmas that overlap [lo, hi), at most max.
func (mm *MemoryManager) ProbeMaps(ctx context.Context, lo, hi hostarch.Addr, max int) []string {
	mm.mappingMu.RLock()
	defer mm.mappingMu.RUnlock()
	var out []string
	for vseg := mm.vmas.LowerBoundSegment(lo); vseg.Ok() && vseg.Start() < hi && len(out) < max; vseg = vseg.NextSegment() {
		out = append(out, string(bytes.TrimSpace(mm.vmaMapsEntryLocked(ctx, vseg))))
	}
	return out
}
