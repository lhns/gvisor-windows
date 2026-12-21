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

// stackAllocWindow is GVISOR_STACK_ALLOC_WINDOW (bytes, a power of two from a
// page to below a huge page; 0: off): a fault in a stack allocates that window
// around it instead of up to the huge page around it. On Windows the memory file
// commits what is allocated, and the first touch of an 8 MiB stack committed up to
// 2 MiB (an idle sleep held 0.4 to 1.5 MB; node platform-stub-commit-per-process).
// The default is defaultStackAllocWindow: 64 KiB on Windows, off elsewhere.
var stackAllocWindow = func() uint64 {
	if _, ok := os.LookupEnv("GVISOR_STACK_ALLOC_WINDOW"); !ok {
		return defaultStackAllocWindow
	}
	return windowEnv("GVISOR_STACK_ALLOC_WINDOW")
}()

func windowEnv(name string) uint64 {
	n, err := strconv.ParseUint(os.Getenv(name), 0, 64)
	if err != nil || n < hostarch.PageSize || n >= hostarch.HugePageSize || n&(n-1) != 0 {
		return 0
	}
	return n
}

// windowAligned is ar expanded to w alignment (0: huge page alignment).
func windowAligned(ar hostarch.AddrRange, w uint64) hostarch.AddrRange {
	if w == 0 {
		return hugepageAligned(ar)
	}
	aligned := hostarch.AddrRange{Start: ar.Start &^ hostarch.Addr(w-1), End: ar.End}
	if end := (ar.End + hostarch.Addr(w-1)) &^ hostarch.Addr(w-1); end >= ar.End {
		aligned.End = end
	}
	return aligned
}
