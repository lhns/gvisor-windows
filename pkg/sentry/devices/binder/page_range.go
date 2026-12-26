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

package binder

import (
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
)

// maxMapSize caps a process's receive mapping (binder_alloc_mmap_handler,
// Process::create_mapping).
const maxMapSize = 4 << 20

// pageRange is the memory behind a process's receive mapping, and the
// memmap.Mappable that maps it read-only into the guest.
//
// Ported from Linux drivers/android/binder/page_range.rs (mainline a79543c1),
// minus the shrinker: once a page is allocated it stays until release (ADR 0077,
// "The receive buffer"). The pages are memory-file pages the Sentry fills
// through its own mapping (MemoryFile.MapInternal); the guest only reads them.
//
// How the core uses it, with all offsets relative to the start of the mapping:
//
//   - useRange(startPage, endPage) before writing into a buffer (Rust
//     use_range), allocating the missing pages. ENOMEM when memory is short
//     (BR_FAILED_REPLY with extended error ENOMEM); ESRCH when the guest has
//     unmapped the buffer or the fd is released (BR_DEAD_REPLY, as
//     binder_alloc_new_buf returns -ESRCH without a vma).
//   - stopUsingRange(startPage, endPage) with the FreedRange of an aborted
//     reservation (no-op, see there).
//   - write, copyFromUser, fillZero, read to access buffer bytes.
//   - release() when the process is released.
//
// The guest sees allocated pages read-only; touching a page that was never
// allocated raises SIGBUS (Linux: VM_MIXEDMAP, binder_vm_fault returns
// VM_FAULT_SIGBUS). A page allocated after the guest's first fault becomes
// visible on its next fault: Translate failures are not cached by mm.
type pageRange struct {
	memmap.MappableNoHugepages

	mf *pgalloc.MemoryFile
	// memCgID is the receiver's memory cgroup, charged for every page even
	// though the sender's task allocates it.
	memCgID uint32

	mu sync.Mutex
	// pages has one entry per page of the mapping; a zero-length range means
	// not allocated yet. Entries only change from empty to allocated (and
	// back to empty in release), so a FileRange read under mu stays valid
	// until release.
	pages []memmap.FileRange
	// mapped is the number of bytes of the mapping the guest has in some
	// address space. Zero means the guest unmapped it (or never mapped it).
	mapped uint64
	// everMapped is set by the first AddMapping; Rust treats the mapping as
	// registered for good from then on, even after the guest unmaps it.
	everMapped bool
	// base is the guest address of the start of the mapping, as of the first
	// AddMapping.
	base     hostarch.Addr
	released bool
}

// newPageRange returns a pageRange of numPages pages (at most
// maxMapSize/PageSize), allocating nothing yet.
func newPageRange(mf *pgalloc.MemoryFile, memCgID uint32, numPages int) *pageRange {
	return &pageRange{
		mf:      mf,
		memCgID: memCgID,
		pages:   make([]memmap.FileRange, numPages),
	}
}

// size returns the size of the mapping in bytes.
func (p *pageRange) size() uint64 {
	return uint64(len(p.pages)) * hostarch.PageSize
}

// isMapped reports whether the guest ever mapped the range.
func (p *pageRange) isMapped() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.everMapped
}

// userAddr returns the guest address of byte off of the mapping (the value the
// core hands to the receiver as a buffer pointer). Valid once the guest has
// mapped the range.
func (p *pageRange) userAddr(off uint64) hostarch.Addr {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.base + hostarch.Addr(off)
}

// useRange makes sure pages [startPage, endPage) are allocated. If it fails
// nothing from this call stays allocated.
func (p *pageRange) useRange(startPage, endPage int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.mapped == 0 || p.released {
		return linuxerr.ESRCH
	}
	if startPage >= endPage {
		return nil
	}
	if startPage < 0 || endPage > len(p.pages) {
		return linuxerr.EINVAL
	}

	// One allocation per run of missing pages; they are contiguous in the file.
	type run struct {
		first int
		fr    memmap.FileRange
	}
	var runs []run
	for i := startPage; i < endPage; {
		if p.pages[i].Length() != 0 {
			i++
			continue
		}
		j := i
		for j < endPage && p.pages[j].Length() == 0 {
			j++
		}
		fr, err := p.mf.Allocate(uint64(j-i)*hostarch.PageSize, pgalloc.AllocOpts{
			Kind:    usage.Anonymous,
			MemCgID: p.memCgID,
		})
		if err != nil {
			for _, r := range runs {
				p.mf.DecRef(r.fr)
			}
			return linuxerr.ENOMEM
		}
		runs = append(runs, run{i, fr})
		i = j
	}
	for _, r := range runs {
		for k := uint64(0); k < r.fr.Length()/hostarch.PageSize; k++ {
			start := r.fr.Start + k*hostarch.PageSize
			p.pages[uint64(r.first)+k] = memmap.FileRange{Start: start, End: start + hostarch.PageSize}
		}
	}
	return nil
}

// stopUsingRange tells the page range that pages [startPage, endPage) have no
// buffer any more. The Rust driver puts them on the shrinker's LRU list; this
// port has no shrinker, so the pages stay allocated until release and reuse
// finds them. The call stays so the core keeps the driver's structure and a
// shrinker can be added here.
func (p *pageRange) stopUsingRange(startPage, endPage int) {}

// spans returns the memory-file ranges backing bytes [off, off+n) of the
// mapping, or EFAULT if the range leaves the mapping or touches a page that
// was never allocated (Rust: iterate()). It also returns the whole pages they
// lie in, pinned with a reference so a concurrent release cannot free them
// mid-copy; the caller must unpin them.
func (p *pageRange) spans(off, n uint64) (frs, pins []memmap.FileRange, err error) {
	if n == 0 {
		return nil, nil, nil
	}
	end := off + n
	if end < off || end > p.size() {
		return nil, nil, linuxerr.EFAULT
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.released {
		return nil, nil, linuxerr.EFAULT
	}
	for off < end {
		page := off / hostarch.PageSize
		inPage := off % hostarch.PageSize
		fr := p.pages[page]
		if fr.Length() == 0 {
			return nil, nil, linuxerr.EFAULT
		}
		l := min(end-off, hostarch.PageSize-inPage)
		frs = append(frs, memmap.FileRange{Start: fr.Start + inPage, End: fr.Start + inPage + l})
		pins = append(pins, fr)
		off += l
	}
	for _, fr := range pins {
		p.mf.IncRef(fr, p.memCgID)
	}
	return frs, pins, nil
}

// unpin drops the references spans took.
func (p *pageRange) unpin(pins []memmap.FileRange) {
	for _, fr := range pins {
		p.mf.DecRef(fr)
	}
}

// blocks maps the memory-file ranges for writing or reading by the Sentry.
func (p *pageRange) blocks(frs []memmap.FileRange, at hostarch.AccessType) ([]safemem.BlockSeq, error) {
	seqs := make([]safemem.BlockSeq, 0, len(frs))
	for _, fr := range frs {
		bs, err := p.mf.MapInternal(fr, at)
		if err != nil {
			return nil, linuxerr.EFAULT
		}
		seqs = append(seqs, bs)
	}
	return seqs, nil
}

// write copies src to the mapping at off. The pages must be in use.
func (p *pageRange) write(off uint64, src []byte) error {
	frs, pins, err := p.spans(off, uint64(len(src)))
	if err != nil {
		return err
	}
	defer p.unpin(pins)
	seqs, err := p.blocks(frs, hostarch.Write)
	if err != nil {
		return err
	}
	for i, bs := range seqs {
		n := frs[i].Length()
		if _, err := safemem.CopySeq(bs, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(src[:n]))); err != nil {
			return linuxerr.EFAULT
		}
		src = src[n:]
	}
	return nil
}

// read copies len(dst) bytes at off of the mapping to dst. The pages must be
// in use.
func (p *pageRange) read(off uint64, dst []byte) error {
	frs, pins, err := p.spans(off, uint64(len(dst)))
	if err != nil {
		return err
	}
	defer p.unpin(pins)
	seqs, err := p.blocks(frs, hostarch.Read)
	if err != nil {
		return err
	}
	for i, bs := range seqs {
		n := frs[i].Length()
		if _, err := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(dst[:n])), bs); err != nil {
			return linuxerr.EFAULT
		}
		dst = dst[n:]
	}
	return nil
}

// fillZero zeroes n bytes at off. The pages must be in use.
func (p *pageRange) fillZero(off, n uint64) error {
	frs, pins, err := p.spans(off, n)
	if err != nil {
		return err
	}
	defer p.unpin(pins)
	seqs, err := p.blocks(frs, hostarch.Write)
	if err != nil {
		return err
	}
	for _, bs := range seqs {
		if _, err := safemem.ZeroSeq(bs); err != nil {
			return linuxerr.EFAULT
		}
	}
	return nil
}

// copyFromUser copies n bytes from addr in the memory io (the sender's) to the
// mapping at off, straight into the pages (Rust copy_from_user_slice). The
// pages must be in use. mu is not held while reading the sender's memory: it
// may be the same address space as the mapping, whose faults take mu.
func (p *pageRange) copyFromUser(ctx context.Context, io usermem.IO, off uint64, addr hostarch.Addr, n uint64) error {
	frs, pins, err := p.spans(off, n)
	if err != nil {
		return err
	}
	defer p.unpin(pins)
	seqs, err := p.blocks(frs, hostarch.Write)
	if err != nil {
		return err
	}
	for i, bs := range seqs {
		l := frs[i].Length()
		ar, ok := addr.ToRange(l)
		if !ok {
			return linuxerr.EFAULT
		}
		n, err := io.CopyInTo(ctx, hostarch.AddrRangeSeqOf(ar), &safemem.BlockSeqWriter{Blocks: bs}, usermem.IOOpts{})
		if err != nil {
			return err
		}
		if uint64(n) != l {
			return linuxerr.EFAULT
		}
		addr += hostarch.Addr(l)
	}
	return nil
}

// release returns all pages to the memory file and makes later use fail. Called
// when the process is released, after the guest's mapping holds no reference to
// the file. Copies in flight keep their pages until they finish (spans pins
// them).
func (p *pageRange) release() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.released {
		return
	}
	p.released = true
	for i := 0; i < len(p.pages); {
		if p.pages[i].Length() == 0 {
			i++
			continue
		}
		// Free runs that are contiguous in the file together.
		fr := p.pages[i]
		j := i + 1
		for j < len(p.pages) && p.pages[j].Length() != 0 && p.pages[j].Start == fr.End {
			fr.End = p.pages[j].End
			j++
		}
		p.mf.DecRef(fr)
		for ; i < j; i++ {
			p.pages[i] = memmap.FileRange{}
		}
	}
}

// AddMapping implements memmap.Mappable.AddMapping.
func (p *pageRange) AddMapping(ctx context.Context, ms memmap.MappingSpace, ar hostarch.AddrRange, offset uint64, writable bool) error {
	p.mu.Lock()
	if !p.everMapped {
		p.everMapped = true
		p.base = ar.Start - hostarch.Addr(offset)
	}
	p.mapped += uint64(ar.Length())
	p.mu.Unlock()
	return nil
}

// RemoveMapping implements memmap.Mappable.RemoveMapping.
func (p *pageRange) RemoveMapping(ctx context.Context, ms memmap.MappingSpace, ar hostarch.AddrRange, offset uint64, writable bool) {
	p.mu.Lock()
	p.mapped -= uint64(ar.Length())
	p.mu.Unlock()
}

// CopyMapping implements memmap.Mappable.CopyMapping.
func (p *pageRange) CopyMapping(ctx context.Context, ms memmap.MappingSpace, srcAR, dstAR hostarch.AddrRange, offset uint64, writable bool) error {
	return p.AddMapping(ctx, ms, dstAR, offset, writable)
}

// Translate implements memmap.Mappable.Translate. It translates the allocated
// pages from required.Start on, and fails with a BusError (SIGBUS) where the
// next required page is missing.
func (p *pageRange) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var ts []memmap.Translation
	end := required.Start
	for page := required.Start / hostarch.PageSize; page < uint64(len(p.pages)) && end < optional.End; page++ {
		fr := p.pages[page]
		if fr.Length() == 0 {
			break
		}
		src := memmap.MappableRange{Start: page * hostarch.PageSize, End: (page + 1) * hostarch.PageSize}
		if n := len(ts); n > 0 && ts[n-1].Offset+ts[n-1].Source.Length() == fr.Start {
			ts[n-1].Source.End = src.End
		} else if end >= required.End {
			// A translation must overlap required: past it, only extend.
			break
		} else {
			// The vma may be executable (only Write is cleared at mmap).
			ts = append(ts, memmap.Translation{Source: src, File: p.mf, Offset: fr.Start, Perms: hostarch.ReadExecute})
		}
		end = src.End
	}
	if end < required.End {
		return ts, &memmap.BusError{Err: linuxerr.EFAULT}
	}
	return ts, nil
}

// InvalidateUnsavable implements memmap.Mappable.InvalidateUnsavable. Binder
// state is not saved (ADR 0077).
func (p *pageRange) InvalidateUnsavable(ctx context.Context) error {
	return nil
}
