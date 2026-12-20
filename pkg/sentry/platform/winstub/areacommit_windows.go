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

	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
)

// The stub area [AreaLo, AreaHi) (trap table, trampolines, veneers) is a
// section of 1.25 MB per process. Committed whole it was host commit for every
// guest process, of which an idle one writes a few pages; about 1,400 processes
// reached a 16 GB runner's commit limit (node platform-stub-commit-per-process).
// It is reserved now and committed page by page before it is written or read
// (areaWrite, fsGet, fsRaw). The stub only executes or reads what was written.
// WINSTUB_AREA_COMMIT_ALL=1 commits it whole at creation, as before (A/B).
var areaCommitAll = envOn("WINSTUB_AREA_COMMIT_ALL", false)

const areaPageSize = 0x1000

// areaCommit commits the pages of the stub area that [addr, addr+n) touches.
// Committing a page of a reserved section through this view commits it for the
// stub's views too.
//
// Preconditions: [addr, addr+n) is inside the stub area.
func (as *addressSpace) areaCommit(addr, n uint64) {
	if areaCommitAll || n == 0 {
		return
	}
	if as.areaPages == nil {
		as.areaPages = make([]uint64, ((stubasm.AreaHi-stubasm.AreaLo)/areaPageSize+63)/64)
	}
	first := (addr - stubasm.AreaLo) / areaPageSize
	last := (addr + n - 1 - stubasm.AreaLo) / areaPageSize
	for p := first; p <= last; {
		if as.areaPages[p/64]&(1<<(p%64)) != 0 {
			p++
			continue
		}
		// One call for the run of uncommitted pages from p.
		q := p
		for q+1 <= last && as.areaPages[(q+1)/64]&(1<<((q+1)%64)) == 0 {
			q++
		}
		if _, err := windows.VirtualAlloc(uintptr(as.areaView)+uintptr(p*areaPageSize), uintptr((q-p+1)*areaPageSize), windows.MEM_COMMIT, windows.PAGE_READWRITE); err != nil {
			// Out of host commit: there is no way to place the code; the same
			// failure as before, now at the write instead of at creation.
			panic(fmt.Sprintf("winstub: cannot commit the stub area at %#x (%d pages): %v", stubasm.AreaLo+p*areaPageSize, q-p+1, err))
		}
		for r := p; r <= q; r++ {
			as.areaPages[r/64] |= 1 << (r % 64)
		}
		p = q + 1
	}
}
