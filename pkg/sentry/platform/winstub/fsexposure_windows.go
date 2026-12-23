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

//go:build windows && amd64

package winstub

import (
	"fmt"
	"os"

	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
	"gvisor.dev/gvisor/pkg/sentry/profkeys"
)

// Exposure of %fs instructions the patcher never rewrites (node
// platform-fs-unrewritten-sites-silent), GVISOR_PROFSTATS only: where an %fs
// instruction that trapped lives, and whether a zero base provably faults on it.
// Only sites of the second kind ("operand may be mapped") can corrupt silently.

// fsCodeClass names the kind of code at rip. Called with as.mu held.
func (as *addressSpace) fsCodeClass(rip uint64) string {
	if rip >= stubasm.AreaLo && rip < stubasm.AreaHi || rip >= stubasm.FSBig && rip < stubasm.FSBig+stubasm.FSBigSize {
		return "stub or veneer"
	}
	v := as.findView(rip)
	switch {
	case v == nil:
		return "no view (a thread page?)"
	case v.rwx() && v.prot&protW != 0:
		return "writable and executable (JIT)"
	case v.rwx():
		return "shared executable (ADR 0059)"
	case v.raw:
		return "translated (ADR 0049)"
	case v.walk != nil:
		return "lazy file text (ADR 0051, 0059)"
	case v.lazy || as.textData[v.lo].anon:
		return "lazy anonymous text (ADR 0053)"
	}
	for _, r := range as.textData[v.lo].unsure {
		if rip-v.lo >= r.lo && rip-v.lo < r.hi {
			return "outside the FDEs (ADR 0042)"
		}
	}
	return "patched text"
}

// fsForm says whether a zero base provably faults on the %fs access b.
func fsForm(b []byte) string {
	if fsFaultsWithoutBase(b) {
		return "faults without base"
	}
	return "operand may be mapped"
}

// fsExposure counts one trapped execution of the %fs instruction at rip (event:
// what trapped it), its first one per address space as a distinct site, and its
// bytes for code the patcher does not rewrite.
func (as *addressSpace) fsExposure(event string, rip uint64) {
	b, ok := as.readStub(rip, 15)
	if !ok || !hasFSPrefix(b) {
		profkeys.Count("winstub %fs exposure: "+event+", not an %fs instruction", 0)
		return
	}
	if n := insnLen(b); n > 0 {
		b = b[:n]
	}
	as.mu.Lock()
	class := as.fsCodeClass(rip)
	if as.fsSeen == nil {
		as.fsSeen = map[uint64]bool{}
	}
	first := !as.fsSeen[rip]
	as.fsSeen[rip] = true
	as.mu.Unlock()
	k := fmt.Sprintf("winstub %%fs exposure: %s, %s, %s", event, class, fsForm(b))
	profkeys.Count(k, 0)
	if first {
		profkeys.Count(k+", distinct sites", 0)
	}
	if class != "patched text" || !fsFaultsWithoutBase(b) {
		profkeys.Count(fmt.Sprintf("winstub %%fs exposure bytes: %s, %s: % x", event, class, b), 0)
	}
}

// fsStaticScanOn: the sweep of fsStaticScan reads up to 64 MiB per process at its
// release, too slow for every GVISOR_PROFSTATS run: WINSTUB_FSSCAN=1 adds it.
var fsStaticScanOn = profkeys.On && os.Getenv("WINSTUB_FSSCAN") == "1"

// fsStaticScan counts the %fs instructions a linear sweep finds in the code the
// patcher leaves as it is (look-alikes in data included: an upper bound), by kind
// of code and form, with their bytes, at most 64 MiB per address space: whole
// unpatched views, and the unsure ranges of patched text. Called at release.
func (as *addressSpace) fsStaticScan() {
	if as.dead.Load() {
		return
	}
	type rg struct {
		lo, hi uint64
		class  string
	}
	var rs []rg
	as.mu.Lock()
	for _, v := range as.views {
		if v.sys || v.prot&protX == 0 {
			continue
		}
		if v.priv != nil && v.walk == nil && !v.raw && !v.lazy && !as.textData[v.lo].anon {
			for _, u := range as.textData[v.lo].unsure {
				if lo, hi := max(v.lo, v.lo+u.lo), min(v.hi, v.lo+u.hi); lo < hi {
					rs = append(rs, rg{lo, hi, "outside the FDEs (ADR 0042)"})
				}
			}
			continue
		}
		if c := as.fsCodeClass(v.lo); c != "stub or veneer" {
			rs = append(rs, rg{v.lo, v.hi, c})
		}
	}
	as.mu.Unlock()
	budget := uint64(64 << 20)
	for _, r := range rs {
		for lo := r.lo; lo < r.hi && budget > 0; {
			n := min(r.hi-lo, 1<<20, budget)
			budget -= n
			code, ok := as.readStub(lo, int(n))
			lo += n
			if !ok {
				continue
			}
			profkeys.Add("winstub %fs exposure static: bytes scanned, "+r.class, int64(n), 0)
			res := scanTextWant(code, 0, fsAll, nil)
			for _, s := range res.sites {
				if !s.fs {
					continue
				}
				x := s.win[s.s]
				b := code[x.off : x.off+x.n]
				profkeys.Count(fmt.Sprintf("winstub %%fs exposure static: %s, %s", r.class, fsForm(b)), 0)
				profkeys.Count(fmt.Sprintf("winstub %%fs exposure static bytes: %s: % x", r.class, b), 0)
			}
		}
	}
}
