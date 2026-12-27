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
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
)

// HolePuncher is implemented by memmap.MappingIdentity values that can free
// the backing store of a range of the mapped file, like
// vfs_fallocate(FALLOC_FL_PUNCH_HOLE|FALLOC_FL_KEEP_SIZE).
type HolePuncher interface {
	PunchHole(ctx context.Context, mr memmap.MappableRange) error
}

// RemoveRange implements the semantics of Linux's madvise(MADV_REMOVE),
// following mm/madvise.c:madvise_remove() and madvise_walk_vmas() of Linux
// 6.6: each vma in the range must be a shared, writable-able file mapping, and the
// corresponding file range is punched out.
//
// +checklocksexclude:mm.mappingMu
func (mm *MemoryManager) RemoveRange(ctx context.Context, addr hostarch.Addr, length uint64) error {
	addr = hostarch.UntaggedUserAddr(addr)
	ar, err := madviseAddrRange(addr, length)
	if err != nil {
		return err
	}
	if length == 0 {
		return nil
	}

	mm.mappingMu.RLock()
	// Can't defer mm.mappingMu.RUnlock(); it is dropped around PunchHole,
	// which may take fs locks that precede it in the lock order.
	vseg := mm.vmas.LowerBoundSegment(ar.Start)
	lastEnd := ar.Start
	unmapped := false
	for {
		if !vseg.Ok() || vseg.Start() >= ar.End {
			if lastEnd < ar.End {
				unmapped = true
			}
			mm.mappingMu.RUnlock()
			break
		}
		if lastEnd < vseg.Start() {
			unmapped = true
		}
		lastEnd = vseg.End()
		vma := vseg.ValuePtr()
		if vma.mlockMode != memmap.MLockNone {
			mm.mappingMu.RUnlock()
			return linuxerr.EINVAL
		}
		if vma.id == nil || vma.mappable == nil {
			mm.mappingMu.RUnlock()
			return linuxerr.EINVAL
		}
		// Kernels since 6.x check VM_MAYWRITE rather than VM_WRITE (the native
		// control accepts an mprotect'ed read-only shared mapping).
		if vma.private || !vma.maxPerms.Write {
			mm.mappingMu.RUnlock()
			return linuxerr.EACCES
		}
		puncher, ok := vma.id.(HolePuncher)
		if !ok {
			mm.mappingMu.RUnlock()
			return linuxerr.EOPNOTSUPP
		}
		id := vma.id
		id.IncRef()
		mr := vseg.mappableRangeOf(vseg.Range().Intersect(ar))
		mm.mappingMu.RUnlock()
		err := puncher.PunchHole(ctx, mr)
		id.DecRef(ctx)
		if err != nil {
			return err
		}
		if lastEnd >= ar.End {
			break
		}
		mm.mappingMu.RLock()
		vseg = mm.vmas.LowerBoundSegment(lastEnd)
	}
	if unmapped {
		return linuxerr.ENOMEM
	}
	return nil
}
