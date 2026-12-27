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
	"gvisor.dev/gvisor/pkg/sentry/devices/binder/rangealloc"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

// allocationData is what the range allocator stores with each allocated buffer
// (Rust: AllocationInfo).
type allocationData = *allocationInfo

// bufferAllocator keeps track of the buffers in a process's receive mapping.
type bufferAllocator = rangealloc.Allocator[allocationData]

// mmapState is the receive mapping of a Process, created by mmap on its binder
// file (Process.mmap).
//
// Ported from Linux drivers/android/binder/process.rs Process::mmap and
// create_mapping (mainline a79543c1); see also binder.c binder_mmap and
// binder_alloc.c binder_alloc_mmap_handler (v7.0).
//
// For the core: after a successful mmap, pages() returns the page range (the
// memory buffers are written into) and allocator() the allocator that hands out
// offsets in it; both are nil before. The allocator is not synchronized, the
// core guards it with the process lock. A buffer is: ReserveNew, useRange for
// its pages, write the data, ReservationCommit. Freeing it: ReserveExisting,
// ReservationAbort, stopUsingRange with the returned FreedRange. The guest
// address of a buffer is pages().userAddr(offset).
type mmapState struct {
	mu    sync.Mutex
	pr    *pageRange
	alloc *bufferAllocator
}

// pages returns the receive buffer's memory, or nil before mmap.
func (s *mmapState) pages() *pageRange {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pr
}

// allocator returns the receive buffer's allocator, or nil before mmap.
func (s *mmapState) allocator() *bufferAllocator {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.alloc
}

// configure implements the mmap rules of a binder file (see MMapOpts): the
// mapping is read-only forever, not inherited by fork, at most maxMapSize long
// and can exist once. fd is the file description being mapped; opener the
// thread group that opened it, the only one that may map it (Rust:
// this.task != current.group_leader).
func (s *mmapState) configure(ctx context.Context, fd *vfs.FileDescription, opener *kernel.ThreadGroup, opts *memmap.MMapOpts) error {
	if t := kernel.TaskFromContext(ctx); t == nil || t.ThreadGroup() != opener {
		return linuxerr.EINVAL
	}
	if opts.Fixed && opts.Addr == 0 {
		return linuxerr.EINVAL
	}
	if opts.Perms.Write {
		return linuxerr.EPERM
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pr != nil && s.pr.isMapped() {
		return linuxerr.EBUSY
	}
	size := min(opts.Length, maxMapSize)
	if size == 0 {
		return linuxerr.EINVAL
	}
	// A previous attempt that mm rejected after we configured it left an
	// unmapped state behind: reuse it, or replace it when the size differs.
	if s.pr == nil || s.pr.size() != size {
		mf := pgalloc.MemoryFileFromContext(ctx)
		if mf == nil {
			return linuxerr.ENOMEM
		}
		s.pr = newPageRange(mf, pgalloc.MemoryCgroupIDFromContext(ctx), int(size/hostarch.PageSize))
		s.alloc = rangealloc.New[allocationData](size)
	}

	opts.Offset = 0
	opts.MaxPerms.Write = false // mprotect to writable is EACCES
	opts.DontFork = true        // VM_DONTCOPY
	return vfs.GenericConfigureMMap(fd, s.pr, opts)
}

// takeAllocator detaches the allocator so that the buffers still held can be
// finished (TakeForEach) while their pages are still readable; later buffer
// operations find no mapping.
func (s *mmapState) takeAllocator() *bufferAllocator {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.alloc
	s.alloc = nil
	return a
}

// release frees the receive buffer's memory; called when the Process is
// released, after the buffers were finished.
func (s *mmapState) release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pr != nil {
		s.pr.release()
	}
	s.alloc = nil
}

// ConfigureMMap implements vfs.FileDescriptionImpl.ConfigureMMap.
func (fd *FD) ConfigureMMap(ctx context.Context, opts *memmap.MMapOpts) error {
	return fd.proc.mmap.configure(ctx, &fd.vfsfd, fd.proc.tg, opts)
}
