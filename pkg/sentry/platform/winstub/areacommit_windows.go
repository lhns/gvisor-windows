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

package winstub

import (
	"fmt"
	"log"
	"unsafe"

	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
)

// The stub area [AreaLo, AreaHi) (trap table, trampolines, veneers) is a
// section of 1.25 MB per process. Committed whole it was host commit for every
// guest process, of which an idle one writes a few pages; about 1,400 processes
// reached a 16 GB runner's commit limit (node platform-stub-commit-per-process).
// It is reserved now: its first 328 KiB (trap table, trap code, stub code,
// areaEager) is committed in one call when the process is created, and the
// veneers above it page by page before they are written or read (areaWrite,
// fsGet, fsRaw). The stub only executes or reads what was written.
// WINSTUB_AREA_COMMIT_ALL=1 commits it whole at creation, as before (A/B).
var areaCommitAll = envOn("WINSTUB_AREA_COMMIT_ALL", false)

// areaPageSize is the unit committed on demand.
const areaPageSize = 0x1000

// areaEager is the part of the stub area every process writes, committed in one
// call when the process is created (areaCommitEager): the trap table, the trap
// code and the stub code, contiguous from AreaLo, 328 KiB. Committed page by
// page as sites were patched it cost a new process many commit calls (postgres
// initdb, which starts many processes, 1.28x in the merge speed gate,
// windows-profile 50654381029); the veneers above it are written by few
// processes and stay on demand.
const areaEager = stubasm.StubCode + stubasm.StubCodeSize - stubasm.AreaLo

// areaCommitFail, when set (tests), makes every commit fail as if host commit
// were exhausted.
var areaCommitFail func() bool

// areaCommit commits the pages of the stub area that [addr, addr+n) touches.
// Committing a page of a reserved section through this view commits it for the
// stub's views too. It returns false when host commit is exhausted: the address
// space is then dead (markDead), so its process is killed at its next switch
// (SIGKILL) and nothing ever runs the code that could not be placed. The
// Sentry and the other processes carry on, as when CreateProcess fails.
//
// The overflow of the shared veneers (ADR 0073) is committed the same way.
//
// Preconditions: [addr, addr+n) is inside the stub area or the overflow.
func (as *addressSpace) areaCommit(addr, n uint64) bool {
	if n == 0 || areaCommitAll && addr < stubasm.VeneersShared2 {
		return true
	}
	if as.dead.Load() {
		return false
	}
	as.areaMu.Lock()
	err := as.areaCommitLocked(addr, n)
	as.areaMu.Unlock()
	if err == nil {
		return true
	}
	log.Printf("winstub: stub process %d: %v; the guest process is killed (platform-stub-commit-per-process)", as.wpid, err)
	as.dead.Store(true)
	// The wake-up of its waiting threads takes as.tmu, which a caller may hold.
	go as.markDead()
	return false
}

// +checklocks:as.areaMu
func (as *addressSpace) areaCommitLocked(addr, n uint64) error {
	// The low stub area, or the overflow of the shared veneers (ADR 0073).
	lo, size, view, pages := stubasm.AreaLo, stubasm.AreaHi-stubasm.AreaLo, as.areaView, &as.areaPages
	if addr >= stubasm.VeneersShared2 {
		lo, size, view, pages = stubasm.VeneersShared2, stubasm.VeneersShared2Size, as.ovView, &as.ovPages
	}
	if *pages == nil {
		*pages = make([]uint64, (size/areaPageSize+63)/64)
	}
	bits := *pages
	first := (addr - lo) / areaPageSize
	last := (addr + n - 1 - lo) / areaPageSize
	for p := first; p <= last; {
		if bits[p/64]&(1<<(p%64)) != 0 {
			p++
			continue
		}
		// One call for the run of uncommitted pages from p.
		q := p
		for q+1 <= last && bits[(q+1)/64]&(1<<((q+1)%64)) == 0 {
			q++
		}
		if areaCommitFail != nil && areaCommitFail() {
			return fmt.Errorf("cannot commit the stub area at %#x (%d pages): injected failure", lo+p*areaPageSize, q-p+1)
		}
		if _, err := windows.VirtualAlloc(uintptr(view)+uintptr(p*areaPageSize), uintptr((q-p+1)*areaPageSize), windows.MEM_COMMIT, windows.PAGE_READWRITE); err != nil {
			return fmt.Errorf("cannot commit the stub area at %#x (%d pages): %w", lo+p*areaPageSize, q-p+1, err)
		}
		for r := p; r <= q; r++ {
			bits[r/64] |= 1 << (r % 64)
		}
		p = q + 1
	}
	return nil
}

// areaPtr returns where the stub-area address addr is in the Sentry's views: the
// low area's, or the overflow's of the shared veneers.
func (as *addressSpace) areaPtr(addr uint64) unsafe.Pointer {
	if addr >= stubasm.VeneersShared2 {
		return unsafe.Add(as.ovView, addr-stubasm.VeneersShared2)
	}
	return unsafe.Add(as.areaView, addr-stubasm.AreaLo)
}
