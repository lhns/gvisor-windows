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

import "gvisor.dev/gvisor/pkg/hostarch"

// AnonymousAt reports whether addr lies in a private anonymous vma (no file
// behind it). Spike measurement only (GVISOR_DRSIGNALS, results 3w).
//
// +checklocksexclude:mm.mappingMu
func (mm *MemoryManager) AnonymousAt(addr hostarch.Addr) bool {
	mm.mappingMu.RLock()
	defer mm.mappingMu.RUnlock()
	vseg := mm.vmas.FindSegment(addr)
	return vseg.Ok() && vseg.ValuePtr().mappable == nil
}
