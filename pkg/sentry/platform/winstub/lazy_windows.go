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
	"bytes"
	"cmp"
	"log"
	"os"
	"slices"

	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/profkeys"
)

// Lazy patching of anonymous code (ADR 0047). Memory the guest made executable
// without write (mmap or mprotect to read-execute) and that has no file is a JIT's
// or a loader's: it holds code and, often, data next to it. It is not scanned when
// it is mapped. It is mapped as a read-only view of the shared memory, and the
// first instruction fetch from a page is an access violation of kind 8, a debug
// event: patchLazy patches that page as text, maps the private copy read-execute in
// its place and the thread runs the fetch again. A page that never runs keeps the
// guest's bytes; data in a page that runs code is patched, as in any text. The
// fetch address is an instruction start for certain, and the sweep of the page
// resumes there (lazyEntry): data before it must not swallow it. Its %fs sites
// are not patched (ADR 0053): fsFault runs those that execute.
//
// A lazy view is a view of the shared memory like a read-only mapping: the text
// cache and the history of text operations know text views only, and the patch of
// a page is one more text piece mapped at that time (mapText), so they need no
// record of it.
//
// The lazy text of a file (a binary with no section headers, e.g. packed with UPX)
// is patched by the flow of the code instead (walk.go): the page holding code and
// compressed data would have its data patched, and the decompressor reads it. See
// walkText.

// lazyOn can be turned off (WINSTUB_LAZYTEXT=0): such code is patched when it is
// mapped, as other text.
var lazyOn = os.Getenv("WINSTUB_LAZYTEXT") != "0"

// accessKindExecute is ExceptionInformation[0] of an access violation caused by an
// instruction fetch (data execution prevention).
const accessKindExecute = 8

const lazyPage = 4096

// patchLazy handles an instruction fetch fault at addr: if addr lies in a lazy
// view, the page holding it is patched and mapped in the view's place, and the
// thread can run the fetch again. It reports false if it is not (any more: the
// guest may have mapped something else there since) or the page could not be
// patched.
func (as *addressSpace) patchLazy(addr, rip uint64) bool {
	const page = lazyPage
	lo := addr &^ (page - 1)
	t0 := qpc()
	as.mu.Lock()
	defer as.mu.Unlock()
	v := as.findView(lo)
	if v != nil && !v.lazy && v.isText() {
		// Another thread patched the page after this one's fetch faulted: run the
		// fetch again. (Sent to the Sentry, the fault would map the range lazily
		// again, under threads that run there.)
		debugf("lazy page %#x: patched by another thread since the fetch of %#x faulted; fetch again", lo, addr)
		return true
	}
	if v == nil || !v.lazy {
		return false
	}
	if v.walk != nil {
		ok := as.patchWalked(v.walk, lo, addr, rip)
		if ok && profkeys.On {
			profkeys.Count("winstub text: lazy file page patched by the flow", qpc()-t0)
		}
		return ok
	}
	content, ok := as.readStub(lo, page)
	if !ok {
		return false
	}
	if err := as.removeRange(lo, lo+page); err != nil {
		debugf("lazy page %#x: %v", lo, err)
		return false
	}
	if profkeys.On {
		var below []byte
		if lo >= 14 {
			below, _ = as.readStub(lo-14, 14)
		}
		countLazyNeed("anonymous", content, below)
	}
	// A failure leaves the page unmapped: the thread faults again, now as for any
	// address that is not mapped, and the Sentry maps it.
	if err := as.mapText(lo, lo+page, content, nil, nil, nil, nil, nil, as.lazyEntry(addr, rip, lo, content), nil, platform.TextSource{}); err != nil {
		debugf("lazy page %#x: %v", lo, err)
		return false
	}
	debugf("lazy page %#x patched at the fetch of %#x (rip %#x)", lo, addr, rip)
	if profkeys.On {
		profkeys.Count("winstub text: lazy page patched at its first fetch", qpc()-t0)
	}
	return true
}

// countLazyNeed counts, for the measurement of how many lazily patched pages need
// no patch at all, whether the page has a byte that could start a patched site:
// the rule of the pre-filter in scanTextWant (no 0f 05 pair, last byte not 0f, no
// 64), extended over both page edges. below is the 14 bytes before the page (nil
// if unreadable): a 0f there with 05 first in the page makes a pair, and a 64
// there is a %fs prefix of an instruction that can run into the page (the reach
// of 14 bytes of text_windows.go).
func countLazyNeed(kind string, page, below []byte) {
	verdict := "has a candidate"
	switch {
	case bytes.IndexByte(page, 0x64) >= 0 || page[len(page)-1] == 0x0F || bytes.Contains(page, []byte{0x0F, 0x05}):
	case len(below) < 14:
		verdict = "unknown neighbour"
	case bytes.IndexByte(below, 0x64) >= 0 || (below[13] == 0x0F && page[0] == 0x05):
	default:
		verdict = "no candidate byte (would need no patch)"
	}
	profkeys.Count("winstub lazy page: "+verdict+", "+kind+" text", 0)
}

// lazyEntry returns the instruction start that the first fetch of the lazy page at
// lo shows, relative to lo, for the sweep to resume there (textInfo.starts): addr,
// or, when an instruction that begins in the page below runs over into this one
// (the fault is at lo, rip below it), the end of that instruction. The caller
// holds as.mu.
// It is never nil: an empty result still marks the page as lazy anonymous text.
func (as *addressSpace) lazyEntry(addr, rip, lo uint64, content []byte) []uint64 {
	if rip == addr {
		return []uint64{addr - lo}
	}
	if addr != lo || rip >= lo || lo-rip >= 15 {
		return []uint64{}
	}
	below, ok := as.readStub(rip, int(lo-rip))
	if !ok {
		return []uint64{}
	}
	b := append(below, content[:15]...)
	if x, _, ok := step(b, 0); ok && x.n > len(below) {
		return []uint64{uint64(x.n - len(below))}
	}
	return []uint64{}
}

// walkText is the domain of one lazy mapping of a file (platform.LazyTextMapper with
// file set): the mapping's original bytes, the flow walker over them, and which of
// its pages are patched. Its views carry it; it goes with them. as.mu guards it.
type walkText struct {
	lo, hi  uint64
	orig    []byte
	w       *walker
	patched map[uint64]bool // pages patched so far, by address
	// cands are the 0f 05 pairs in the patched pages that no reached instruction
	// starts with, by address: a syscall that only an indirect jump reaches would
	// start there. The value ranks them: the fewer odd instructions around, the
	// likelier a real syscall (lower first).
	cands map[uint64]int
}

func newWalkText(lo, hi uint64, orig []byte) *walkText {
	return &walkText{lo: lo, hi: hi, orig: orig, w: newWalker(orig), patched: map[uint64]bool{}, cands: map[uint64]int{}}
}

// patchWalked handles the fetch fault at addr in a lazy view of the domain d: the
// address is an entry of the walk, then the page, and the pages that were patched
// before and now have reached instructions that were not, are patched from the
// original bytes. The caller holds as.mu.
func (as *addressSpace) patchWalked(d *walkText, lo, addr, rip uint64) bool {
	entry := addr
	// An instruction that begins in the page below and runs over into this one
	// faults at the first byte of this page, with rip at its start.
	if rip >= d.lo && rip <= addr && addr-rip < 15 {
		entry = rip
	}
	if !d.w.reached(int(entry - d.lo)) {
		d.w.walk(int(entry - d.lo))
	}
	pages := []uint64{lo}
	for _, p := range d.w.takeDirty() {
		a := d.lo + uint64(p)<<12
		if a == lo || !d.patched[a] {
			continue
		}
		if v := as.findView(a); v == nil || v.walk != d || v.lazy || v.priv == nil {
			delete(d.patched, a) // (unmapped or mapped over since)
			continue
		}
		pages = append(pages, a)
	}
	for i, a := range pages {
		if err := as.walkPage(d, a); err != nil {
			debugf("lazy page %#x: %v", a, err)
			if i == 0 {
				return false
			}
		}
	}
	debugf("lazy page %#x patched by the flow from %#x (rip %#x), %d page(s)", lo, entry, rip, len(pages))
	as.chooseBreakpoints()
	return true
}

// walkPage patches the page at a of d from the original bytes: only the sites the
// walk reached.
func (as *addressSpace) walkPage(d *walkText, a uint64) error {
	off := int(a - d.lo)
	content := bytes.Clone(d.orig[off : off+lazyPage])
	if profkeys.On {
		var below []byte
		if off >= 14 {
			below = d.orig[off-14 : off]
		}
		countLazyNeed("file", content, below)
	}
	if err := as.removeRange(a, a+lazyPage); err != nil {
		return err
	}
	reach := d.w.runs(off, off+lazyPage)
	if reach == nil {
		reach = []span{}
	}
	delete(d.patched, a)
	if err := as.mapText(a, a+lazyPage, content, nil, nil, nil, nil, reach, nil, nil, platform.TextSource{}); err != nil {
		return err
	}
	if v := as.findView(a); v != nil && v.priv != nil {
		v.walk = d
	}
	d.patched[a] = true
	d.findCandidates(a)
	return nil
}

// findCandidates (re)collects the pairs of the page at a that the walk did not reach.
func (d *walkText) findCandidates(a uint64) {
	for c := range d.cands {
		if c >= a && c < a+lazyPage {
			delete(d.cands, c)
		}
	}
	off := int(a - d.lo)
	page := d.orig[off : off+lazyPage]
	for i := 0; i+1 < len(page); i++ {
		if page[i] != 0x0f || page[i+1] != 0x05 || d.w.reached(off+i) {
			continue
		}
		score := badBefore(d.orig, max(0, off+i-dataWindow), off+i) + badBefore(d.orig, off+i+2, min(len(d.orig), off+i+2+dataWindow))
		if d.w.covered(off + i) {
			score += 1000 // inside a reached instruction: unlikely to be entered
		}
		d.cands[a+uint64(i)] = score
	}
}

// chooseBreakpoints picks the most plausible of the unreached syscall candidates in
// the lazy file text of the address space for the hardware breakpoints (dr_windows.go).
// The caller holds as.mu.
func (as *addressSpace) chooseBreakpoints() {
	type cand struct {
		a     uint64
		score int
	}
	var all []cand
	seen := map[*walkText]bool{}
	for _, v := range as.views {
		d := v.walk
		if d == nil || seen[d] {
			continue
		}
		seen[d] = true
		for a, score := range d.cands {
			if pv := as.findView(a); pv != nil && pv.walk == d && !pv.lazy && pv.priv != nil {
				all = append(all, cand{a, score})
			}
		}
	}
	slices.SortFunc(all, func(x, y cand) int {
		if c := cmp.Compare(x.score, y.score); c != 0 {
			return c
		}
		return cmp.Compare(x.a, y.a)
	})
	var want drSet
	for i := 0; i < len(all) && i < len(want); i++ {
		want[i] = all[i].a
	}
	if as.setBreakpoints(want, len(all) > len(want)) {
		log.Printf("winstub: %d candidates for an unreached syscall in lazy file text, execute breakpoints on %#x", len(all), want)
	}
}
