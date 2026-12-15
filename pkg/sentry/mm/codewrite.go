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
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/usermem"
)

// copyOutCode is CopyOut for a write that ignores permissions (a tracer's:
// ptrace POKETEXT, /proc/[pid]/mem) to executable memory of an address space
// that runs such memory from patched copies (platform.CodeWriteObserver, ADR
// 0060 of gvisor-windows). It reads the bytes first, writes, tells the address
// space both and unmaps the pages from it, so that the next fetch maps the new
// bytes (a breakpoint the tracer set, or the original instruction it put back).
// ok is false if the write is not such a write; the caller then does it.
//
// +checklocksexclude:mm.mappingMu
// +checklocksexclude:mm.activeMu
func (mm *MemoryManager) copyOutCode(ctx context.Context, ar hostarch.AddrRange, src []byte, opts usermem.IOOpts) (n int, err error, ok bool) {
	mm.activeMu.RLock()
	obs, isObs := mm.as.(platform.CodeWriteObserver)
	mm.activeMu.RUnlock()
	if !isObs {
		return 0, nil, false
	}
	exec := false
	mm.mappingMu.RLock()
	for vseg := mm.vmas.LowerBoundSegment(ar.Start); vseg.Ok() && vseg.Start() < ar.End; vseg = vseg.NextSegment() {
		if vseg.ValuePtr().effectivePerms.Execute {
			exec = true
			break
		}
	}
	mm.mappingMu.RUnlock()
	if !exec {
		return 0, nil, false
	}
	old := make([]byte, len(src))
	if m, err := mm.imCopyIn(ctx, ar, old, opts); err != nil || m != len(src) {
		return 0, nil, false
	}
	n, err = mm.imCopyOut(ctx, ar, src, opts)
	if n > 0 {
		obs.CodeWritten(ar.Start, old[:n], src[:n])
		end, _ := (ar.Start + hostarch.Addr(n)).RoundUp()
		mm.activeMu.RLock()
		mm.unmapASLocked(hostarch.AddrRange{Start: ar.Start.RoundDown(), End: end})
		mm.activeMu.RUnlock()
	}
	return n, err, true
}
