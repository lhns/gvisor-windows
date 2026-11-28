// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package pgalloc

import (
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/sentry/usage"
)

// HostMemoryStats is what the memory file holds on the host, for memory
// diagnostics (runsc memdump, docs/results/1v-engine-memory.md).
type HostMemoryStats struct {
	// Chunks are the address ranges [start, end) of the chunks in this process.
	Chunks [][2]uintptr
	// LiveExtents is the number of 2 MiB extents that have a section: what
	// the memory file commits.
	LiveExtents uint64
	// ByKind is the size of the used pages per memory kind, Waste the size
	// of pages freed but not yet released.
	ByKind [usage.Mapped + 1]uint64
	Waste  uint64
}

// HostMemoryStats returns the memory file's host state.
func (f *MemoryFile) HostMemoryStats() HostMemoryStats {
	var s HostMemoryStats
	for _, c := range f.chunksLoad() {
		if c.mapping == 0 {
			continue
		}
		s.Chunks = append(s.Chunks, [2]uintptr{c.mapping, c.mapping + chunkSize})
		if c.ext != nil {
			for e := range c.ext.sec {
				if atomic.LoadUintptr(&c.ext.sec[e]) != 0 {
					s.LiveExtents++
				}
			}
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for seg := f.memAcct.FirstSegment(); seg.Ok(); seg = seg.NextSegment() {
		v := seg.ValuePtr()
		if v.wasteOrReleasing {
			s.Waste += seg.Range().Length()
		} else if int(v.kind) < len(s.ByKind) {
			s.ByKind[v.kind] += seg.Range().Length()
		}
	}
	return s
}
