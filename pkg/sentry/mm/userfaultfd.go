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
	"sync"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/usage"
)

// The memory-management half of userfaultfd (ADR 0081), SIGBUS mode only,
// following Linux 6.6 fs/userfaultfd.c (userfaultfd_register,
// userfaultfd_unregister, userfaultfd_release, userfaultfd_copy,
// userfaultfd_zeropage, userfaultfd_api) and mm/userfaultfd.c (mfill_atomic).
//
// A vma registered with a Uffd (vma.uffd) never gets a pma for a missing page
// by faulting (see getPMAsInternalLocked); the application's access raises
// SIGBUS and the registrant fills the page with Copy or Zeropage. Not
// implemented: blocking mode (the event queue), WP and MINOR modes, shared
// and file mappings, the event features. UFFDIO_API accepts only
// UFFD_FEATURE_SIGBUS, and Register refuses a context without it.

// UnprivilegedUserfaultfd is vm.unprivileged_userfaultfd (0 or 1): whether
// userfaultfd(2) without UFFD_USER_MODE_ONLY needs no CAP_SYS_PTRACE.
var UnprivilegedUserfaultfd atomicbitops.Int32

// uffdLive counts the Uffds that exist, so that checkpointing can refuse.
var uffdLive atomic.Int64

// UffdCount returns the number of userfaultfd contexts that exist.
func UffdCount() int64 {
	return uffdLive.Load()
}

// uffdChunk is the number of bytes UFFDIO_COPY and ZEROPAGE install between
// two acquisitions of the mm locks, and the size of the buffer a copy source
// is staged in.
const uffdChunk = 1 << 20

// Uffd is a userfaultfd context (struct userfaultfd_ctx). vmas point to it; it
// points to the memory manager of the task that created it, as Linux's
// ctx->mm does, without keeping the mappings alive: mm.users is what says
// whether the address space exists.
type Uffd struct {
	mm *MemoryManager

	// mu protects initialized and features.
	mu          sync.Mutex
	initialized bool
	features    uint64

	released atomic.Bool
}

// NewUffd returns a context for mm, which must be the creating task's.
func NewUffd(mm *MemoryManager) *Uffd {
	uffdLive.Add(1)
	mm.uffds.Add(1)
	return &Uffd{mm: mm}
}

// Initialized returns whether UFFDIO_API succeeded.
func (u *Uffd) Initialized() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.initialized
}

// Init performs the state change of UFFDIO_API. The caller has validated
// features. It fails if the handshake was already done.
func (u *Uffd) Init(features uint64) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.initialized {
		return linuxerr.EINVAL
	}
	u.initialized = true
	u.features = features
	return nil
}

func (u *Uffd) sigbusMode() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.initialized && u.features&linux.UFFD_FEATURE_SIGBUS != 0
}

// ValidateRange checks a userfaultfd ioctl range as fs/userfaultfd.c
// validate_range does (validate_unaligned_range if !alignedStart).
func (u *Uffd) ValidateRange(start, length uint64, alignedStart bool) error {
	layout := u.mm.layout
	if alignedStart && start&(hostarch.PageSize-1) != 0 {
		return linuxerr.EINVAL
	}
	if length&(hostarch.PageSize-1) != 0 || length == 0 {
		return linuxerr.EINVAL
	}
	if start < uint64(layout.MinAddr) || start >= uint64(layout.MaxAddr) {
		return linuxerr.EINVAL
	}
	if length > uint64(layout.MaxAddr)-start || start+length <= start {
		return linuxerr.EINVAL
	}
	return nil
}

// uffdCanRegister reports whether vseg may be registered: private anonymous
// memory (vma_can_userfault).
func (v *vma) uffdCanRegister() bool {
	return v.mappable == nil
}

// Register implements UFFDIO_REGISTER for MODE_MISSING and returns the ioctls
// mask for the range. The caller has checked the mode and the range.
//
// Like Linux 6.6 it does not look for holes: the range needs at least one vma,
// and the vmas it has are registered.
func (u *Uffd) Register(ctx context.Context, start, length uint64) (uint64, error) {
	if !u.sigbusMode() {
		// Blocking mode (the event queue) is not implemented.
		return 0, linuxerr.EINVAL
	}
	mm := u.mm
	if !mm.IncUsers() {
		return 0, linuxerr.ENOMEM
	}
	defer mm.DecUsers(ctx)
	ar := hostarch.AddrRange{Start: hostarch.Addr(start), End: hostarch.Addr(start + length)}

	mm.mappingMu.Lock()
	defer mm.mappingMu.Unlock()
	vseg := mm.vmas.LowerBoundSegment(ar.Start)
	if !vseg.Ok() || vseg.Start() >= ar.End {
		return 0, linuxerr.EINVAL
	}
	// Search for incompatible vmas first, so that a failure changes nothing.
	for seg := vseg; seg.Ok() && seg.Start() < ar.End; seg, _ = seg.NextNonEmpty() {
		v := seg.ValuePtr()
		if !v.uffdCanRegister() {
			return 0, linuxerr.EINVAL
		}
		if v.uffd != nil && v.uffd != u {
			return 0, linuxerr.EBUSY
		}
	}
	mm.setUffdLocked(ar, u)
	return 1<<linux.UFFDIO_NR_COPY | 1<<linux.UFFDIO_NR_ZEROPAGE | 1<<linux.UFFDIO_NR_WAKE, nil
}

// Unregister implements UFFDIO_UNREGISTER. As in Linux, it clears the vmas in
// the range whichever context they belong to.
func (u *Uffd) Unregister(ctx context.Context, start, length uint64) error {
	mm := u.mm
	if !mm.IncUsers() {
		return linuxerr.ENOMEM
	}
	defer mm.DecUsers(ctx)
	ar := hostarch.AddrRange{Start: hostarch.Addr(start), End: hostarch.Addr(start + length)}

	mm.mappingMu.Lock()
	defer mm.mappingMu.Unlock()
	vseg := mm.vmas.LowerBoundSegment(ar.Start)
	if !vseg.Ok() || vseg.Start() >= ar.End {
		return linuxerr.EINVAL
	}
	for seg := vseg; seg.Ok() && seg.Start() < ar.End; seg, _ = seg.NextNonEmpty() {
		if !seg.ValuePtr().uffdCanRegister() {
			return linuxerr.EINVAL
		}
	}
	mm.setUffdLocked(ar, nil)
	return nil
}

// setUffdLocked sets vma.uffd to u (nil unregisters) for the vmas in ar,
// splitting at the edges of ar and merging again where possible.
//
// +checklocks:mm.mappingMu
func (mm *MemoryManager) setUffdLocked(ar hostarch.AddrRange, u *Uffd) {
	vseg := mm.vmas.LowerBoundSegmentSplitBefore(ar.Start)
	for vseg.Ok() && vseg.Start() < ar.End {
		vseg = mm.vmas.SplitAfter(vseg, ar.End)
		vseg.ValuePtr().uffd = u
		vseg = mm.vmas.MergePrev(vseg)
		if ar.End <= vseg.End() {
			mm.vmas.MergeNext(vseg)
			return
		}
		vseg, _ = vseg.NextNonEmpty()
	}
}

// Release implements userfaultfd_release: closing the file unregisters every
// vma registered with u.
func (u *Uffd) Release(ctx context.Context) {
	if u.released.Swap(true) {
		return
	}
	uffdLive.Add(-1)
	mm := u.mm
	mm.uffds.Add(-1)
	if !mm.IncUsers() {
		return
	}
	defer mm.DecUsers(ctx)
	mm.mappingMu.Lock()
	defer mm.mappingMu.Unlock()
	changed := false
	for vseg := mm.vmas.FirstSegment(); vseg.Ok(); vseg = vseg.NextSegment() {
		if v := vseg.ValuePtr(); v.uffd == u {
			v.uffd = nil
			changed = true
		}
	}
	if changed {
		mm.vmas.MergeAll()
	}
}

// Copy implements the page installation of UFFDIO_COPY (src != nil: it fills
// buf with the source bytes at offset off, called with no mm lock held) and of
// UFFDIO_ZEROPAGE (src == nil) for the page-aligned range [dst, dst+length),
// like mfill_atomic. It returns the number of bytes done and, if that is less
// than length, why it stopped. The caller reports (n, err) as Linux does:
// n if n > 0, else err.
//
// ESRCH with n == 0 means the context's address space is gone.
func (u *Uffd) Copy(ctx context.Context, dst hostarch.Addr, length uint64, src func(buf []byte, off uint64) error) (uint64, error) {
	mm := u.mm
	if !mm.IncUsers() {
		return 0, linuxerr.ESRCH
	}
	defer mm.DecUsers(ctx)
	whole := hostarch.AddrRange{Start: dst, End: dst + hostarch.Addr(length)}

	// The destination must lie in one registered vma.
	mm.mappingMu.RLock()
	vseg := mm.vmas.FindSegment(dst)
	err := uffdCheckDst(vseg, whole)
	mm.mappingMu.RUnlock()
	if err != nil {
		return 0, err
	}

	var buf []byte
	if src != nil {
		n := uint64(uffdChunk)
		if length < n {
			n = length
		}
		buf = make([]byte, n)
	}
	var done uint64
	for done < length {
		chunk := length - done
		if chunk > uffdChunk {
			chunk = uffdChunk
		}
		if src != nil {
			// Read the source before taking mm locks: it may be in this mm.
			if err := src(buf[:chunk], done); err != nil {
				return done, linuxerr.EFAULT
			}
		}
		n, err := mm.uffdInstall(ctx, whole.Start+hostarch.Addr(done), chunk, buf)
		done += n
		if err != nil {
			return done, err
		}
	}
	return done, nil
}

// uffdCheckDst checks that vseg is a registered private anonymous vma that
// contains ar (mm/userfaultfd.c find_dst_vma and mfill_atomic).
func uffdCheckDst(vseg vmaIterator, ar hostarch.AddrRange) error {
	if !vseg.Ok() || !vseg.Range().IsSupersetOf(ar) || vseg.ValuePtr().uffd == nil {
		return linuxerr.ENOENT
	}
	if !vseg.ValuePtr().uffdCanRegister() {
		return linuxerr.EINVAL
	}
	return nil
}

// uffdInstall installs the pages of [start, start+length) with the contents
// of buf (zero pages if buf is nil), stopping at the first page that is
// already there.
func (mm *MemoryManager) uffdInstall(ctx context.Context, start hostarch.Addr, length uint64, buf []byte) (uint64, error) {
	ar := hostarch.AddrRange{Start: start, End: start + hostarch.Addr(length)}
	mm.mappingMu.RLock()
	defer mm.mappingMu.RUnlock()
	vseg := mm.vmas.FindSegment(start)
	if err := uffdCheckDst(vseg, ar); err != nil {
		return 0, err
	}
	vma := vseg.ValuePtr()
	memCgID := pgalloc.MemoryCgroupIDFromContext(ctx)
	allocDir := mm.getAllocationDirection(ar, vma)

	mm.activeMu.Lock()
	defer mm.activeMu.Unlock()
	var done uint64
	for addr := ar.Start; addr < ar.End; addr += hostarch.PageSize {
		pageAR := hostarch.AddrRange{Start: addr, End: addr + hostarch.PageSize}
		pseg, pgap := mm.pmas.Find(addr)
		if pseg.Ok() {
			return done, linuxerr.EEXIST
		}
		opts := pgalloc.AllocOpts{
			Kind:    usage.Anonymous,
			MemCgID: memCgID,
			Mode:    pgalloc.AllocateUncommitted,
			Dir:     allocDir,
		}
		if buf != nil {
			page := buf[done : done+hostarch.PageSize]
			reader := safemem.BlockSeqReader{Blocks: safemem.BlockSeqOf(safemem.BlockFromSafeSlice(page))}
			opts.Mode = pgalloc.AllocateAndWritePopulate
			opts.ReaderFunc = reader.ReadToBlocks
		}
		fr, err := mm.mf.Allocate(hostarch.PageSize, opts)
		if err != nil || fr.Length() != hostarch.PageSize {
			return done, linuxerr.ENOMEM
		}
		mm.addRSSLocked(pageAR)
		mm.pmas.Insert(pgap, pageAR, pma{
			file:           mm.mf,
			off:            fr.Start,
			translatePerms: hostarch.AnyAccess,
			effectivePerms: vma.effectivePerms,
			maxPerms:       vma.maxPerms,
			private:        true,
			anon:           true,
		})
		done += hostarch.PageSize
	}
	return done, nil
}

// SetNoHugepage implements madvise MADV_NOHUGEPAGE (noHugepage) and
// MADV_HUGEPAGE (!noHugepage) for the page-aligned range.
//
// +checklocksexclude:mm.mappingMu
func (mm *MemoryManager) SetNoHugepage(addr hostarch.Addr, length uint64, noHugepage bool) error {
	addr = hostarch.UntaggedUserAddr(addr)
	return mm.madviseMutateVMAs(addr, length, func(vseg vmaIterator) error {
		vseg.ValuePtr().noHugepage = noHugepage
		return nil
	})
}
