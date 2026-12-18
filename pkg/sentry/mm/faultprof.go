package mm

import (
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/profkeys"
)

// countFault counts a user fault by access, vma kind, first touch (no pma at the
// address yet) and vma size, for the profile (GVISOR_PROFSTATS). It only reads.
//
// Preconditions: mm.mappingMu is locked for reading; vseg is the vma at addr.
//
// +checklocksignore
func (mm *MemoryManager) countFault(addr hostarch.Addr, at hostarch.AccessType, vseg vmaIterator) {
	acc := "read"
	switch {
	case at.Execute:
		acc = "exec"
	case at.Write:
		acc = "write"
	}
	v := vseg.ValuePtr()
	kind := "anon-shared"
	switch {
	case v.mappable == nil:
		kind = "anon-private"
	case v.private:
		kind = "file-private"
	case v.id != nil:
		kind = "file-shared"
	}
	mm.activeMu.RLock()
	first := !mm.pmas.FindSegment(addr).Ok()
	mm.activeMu.RUnlock()
	touch := "again"
	if first {
		touch = "first-touch"
	}
	size := "vma>=16M"
	switch n := vseg.Range().Length(); {
	case n < 64<<10:
		size = "vma<64K"
	case n < 1<<20:
		size = "vma<1M"
	case n < 16<<20:
		size = "vma<16M"
	}
	profkeys.Count("mm fault: "+acc+" "+kind+" "+touch+" "+size, 0)
}
