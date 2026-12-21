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
	"os"
	"strconv"

	"gvisor.dev/gvisor/pkg/hostarch"
)

// anonAllocWindow is GVISOR_ANON_ALLOC_WINDOW (bytes, a power of two from a page
// to below a huge page; unset or anything else: off). An experiment of node
// platform-stub-commit-per-process: on Windows the memory file commits what is
// allocated, and a fault in private anonymous memory (or a copy-on-write break of
// data) allocates up to the whole huge page around it. With the window set it
// allocates the window around the fault instead: less commit, more faults.
var anonAllocWindow = func() uint64 {
	n, err := strconv.ParseUint(os.Getenv("GVISOR_ANON_ALLOC_WINDOW"), 0, 64)
	if err != nil || n < hostarch.PageSize || n >= hostarch.HugePageSize || n&(n-1) != 0 {
		return 0
	}
	return n
}()

// allocAligned is the range a fault in ar may allocate or copy: ar expanded to
// huge page alignment, or to the window's when anonAllocWindow is set.
func allocAligned(ar hostarch.AddrRange) hostarch.AddrRange {
	w := anonAllocWindow
	if w == 0 {
		return hugepageAligned(ar)
	}
	aligned := hostarch.AddrRange{Start: ar.Start &^ hostarch.Addr(w-1), End: ar.End}
	if end := (ar.End + hostarch.Addr(w-1)) &^ hostarch.Addr(w-1); end >= ar.End {
		aligned.End = end
	}
	return aligned
}
