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
	"unsafe"

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
	"gvisor.dev/gvisor/pkg/sentry/profkeys"
)

// mapText patches content, the text that is to be mapped read-execute at
// [lo,hi), and maps it (taking the patch from the text cache if it has one). What
// was mapped there is removed already; the caller holds as.mu. buf is content's
// buffer if it came from textBufs. reach (not nil) makes it a piece of lazy file
// text: the runs of reached instructions, relative to lo (walk.go). starts (not nil)
// makes it a piece of lazy anonymous text: the known instruction starts, relative
// to lo (where it was first fetched). src (not nil) says the content is the file's
// bytes at a generation (ADR 0066), for the memo of the digest.
func (as *addressSpace) mapText(lo, hi uint64, content []byte, buf *[]byte, data, unsure []hostarch.AddrRange, tls []hostarch.Addr, code *platform.TextCode, reach []span, starts []uint64, src *textSrc) error {
	// The same bytes patched after the same history before: take the result.
	t0 := qpc()
	k := as.textKeyFor(lo, hi)
	rel := textInfo{data: relData(lo, hi, data), unsure: relData(lo, hi, unsure), tls: relSlots(lo, tls), anon: starts != nil, starts: starts}
	if code != nil {
		rel.fdes, rel.nosect, rel.kind, rel.fileOff = code.FDEs, code.NoSections, code.ProbeKind, code.FileOff
		for _, e := range code.Entries {
			if a := uint64(e); a >= lo && a < hi {
				rel.entries = append(rel.entries, a-lo)
			}
		}
	}
	if reach != nil {
		rel.walked = true
		for _, r := range reach {
			rel.reach = append(rel.reach, rng{uint64(r.lo), uint64(r.hi)})
		}
	}
	k.data = dataKey(rel)
	want := as.basesWith(k, lo)
	var e *textEntry
	if as.hasTracerBytes(lo, content) {
		as.histOK = false // a tracer's bytes: patched here, never from or into the cache
	} else if !rel.walked {
		// A page patched by the flow is neither looked up nor stored: its patch depends
		// on what the walk reached and on the order a threaded start faults its pages in,
		// which no later start repeats (about 2,000 entries per .NET start never hit,
		// 30 MB, which wiped the cache: windows-profile 50219625857). The history still
		// moves on past it below.
		e = as.textLookup(k, content, want, src)
	}
	refused := ""
	if e != nil {
		defer as.p.texts.done(e)
		as.p.texts.mu.Lock()
		snap, bases := e.after, e.bases
		as.p.texts.mu.Unlock()
		n, why, moved := snap, "", bases != want
		var err error
		taken := false // the cached patch is part of as now (err apart)
		if moved {
			// Made at other places: move it there (textreloc_windows.go).
			var d [2]uint64
			n, why = nil, ""
			for r := range d {
				if (bases[r] == 0) != (want[r] == 0) {
					why = "regions differ"
				}
				d[r] = want[r] - bases[r]
			}
			if why == "" && textCacheOn {
				// Moved while applied; the tests check that against the moved copy.
				var nOld *patchSnap
				var whyOld string
				var before *fullState
				if deltaCheck {
					nOld, whyOld = as.relocSnap(snap, d)
					before = as.fullState()
				}
				tr := qpc()
				taken, why, err = as.relocApply(snap, d, e.histAfter, want)
				if profkeys.On && taken {
					// What a relocation moves (the ms column of the record keys counts records).
					var area int
					for _, a := range snap.area {
						area += len(a.b)
					}
					profkeys.Count("winstub text reloc: relocApply", qpc()-tr)
					profkeys.Count("winstub text reloc records: absAt", int64(len(snap.absAt))*1e6)
					profkeys.Count("winstub text reloc records: fsCache", int64(len(snap.fsCache))*1e6)
					profkeys.Count("winstub text reloc records: fsVen", int64(len(snap.fsVen))*1e6)
					profkeys.Count("winstub text reloc records: restartAt", int64(len(snap.restartAt))*1e6)
					profkeys.Count("winstub text reloc records: area KiB", int64(area>>10)*1e6)
				}
				if deltaCheck {
					if (nOld != nil) != taken || nOld == nil && whyOld != why {
						deltaBad.Add(1)
						debugf("relocation applied differs from relocSnap: applied %v (%q), relocSnap %v (%q)", taken, why, nOld != nil, whyOld)
					} else if nOld != nil && err == nil {
						if why := as.checkDelta(before, nOld); why != "" {
							deltaBad.Add(1)
							debugf("text delta applied differs from the full comparison: %s", why)
						}
					}
				}
			} else if why == "" {
				tr := qpc()
				n, why = as.relocSnap(snap, d)
				if profkeys.On && n != nil {
					profkeys.Count("winstub text reloc: relocSnap", qpc()-tr)
				}
			}
		}
		if !taken && n != nil {
			var before *fullState
			if deltaCheck {
				before = as.fullState()
			}
			ta := qpc()
			err = as.applyDelta(n, e.histAfter, want)
			taken = true
			if profkeys.On && moved {
				profkeys.Count("winstub text reloc: applyDelta", qpc()-ta)
			}
			if before != nil && err == nil {
				if why := as.checkDelta(before, n); why != "" {
					deltaBad.Add(1)
					debugf("text delta applied differs from the full comparison: %s", why)
				}
			}
		}
		if taken {
			if buf != nil && cap(*buf) <= textBufMax {
				textBufs.Put(buf)
			}
			as.p.texts.hits.Add(1)
			what := "cached patch"
			if moved {
				as.p.texts.relocs.Add(1)
				what = "relocated patch"
			}
			if profkeys.On {
				profkeys.Count("winstub text: "+what+sizeClass(lo, hi), qpc()-t0)
			}
			if traceOn {
				Trace("text %#x-%#x: %s (bases %#x, %#x from %#x, %#x) %.3fms (err %v)", lo, hi, what, want[0], want[1], bases[0], bases[1], float64(qpc()-t0)/1e6, err)
			}
			return err
		}
		// Patched here, the state may differ from the relocated one: the
		// history goes on as this address space's own (textStore).
		refused = why
		if profkeys.On {
			profkeys.Count("winstub text: relocation refused, "+why, 0)
		}
	}
	journal := textCacheOn && as.histOK && !rel.walked
	var orig []byte
	if journal {
		orig = append([]byte(nil), content...)
		as.startJournal()
	}
	t1 := qpc()
	scan0 := as.scanNS
	st := as.patchText(content, lo, hi, rel)
	t2 := qpc()
	debugf("text %#x-%#x: %+v unsure ranges %d (fs veneers: %d of %d bytes)", lo, hi, st, len(rel.unsure), as.fcur-stubasm.FSVeneers, stubasm.FSVeneersSize)
	ps, err := as.newPrivate(content, privText)
	if err == nil {
		v := &view{lo: lo, hi: hi, sec: ps.h, prot: protR | protX, priv: ps}
		if err = as.mapView(v); err != nil {
			as.unrefPriv(ps)
		} else {
			as.jotViews(v)
		}
	}
	t3 := qpc()
	if journal {
		d, size, why := as.endJournal()
		if err != nil {
			if d != nil {
				d.release()
			}
			as.histOK = false
			return err
		}
		if d == nil && profkeys.On {
			profkeys.Count("winstub text: no delta kept, "+why, 0)
		}
		as.textStore(k, lo, orig, d, size, src)
	} else if textCacheOn && as.histOK && rel.walked && err == nil {
		as.textStore(k, lo, nil, nil, 0, nil) // (the history moves on with a fresh serial; nothing stored)
	}
	if err != nil {
		return err
	}
	if profkeys.On {
		why := "winstub text: patched, first time"
		if refused != "" {
			why = "winstub text: patched, relocation refused"
		} else if rel.walked {
			why = "winstub text: patched by the flow, not stored"
		} else if !journal {
			why = "winstub text: patched, cache off"
		}
		profkeys.Count(why+sizeClass(lo, hi), qpc()-t0)
		if why == "winstub text: patched, first time" && hi-lo >= bigText {
			// Where a first-time patch of a large piece goes (the scan's own wall time
			// summed over its pieces, the rest of patchText, the section and view, the
			// journal and the store).
			scan := as.scanNS - scan0
			profkeys.Count("winstub first-time part: scan", scan)
			profkeys.Count("winstub first-time part: patch without the scan", t2-t1-scan)
			profkeys.Count("winstub first-time part: section and view", t3-t2)
			profkeys.Count("winstub first-time part: journal and store", qpc()-t3)
			profkeys.Count("winstub first-time part: before (lookup, copy)", t1-t0)
		}
		if st.imm+st.reloc+st.ud2+st.fs+st.fsUD2 == 0 {
			// (nothing rewritten: a patch that would not depend on the patch state)
			profkeys.Count(why+" with no site rewritten"+sizeClass(lo, hi), 0)
		}
	}
	if traceOn {
		Trace("text %#x-%#x: patch %.3fms (scan %.3fms) section and cache %.3fms %+v", lo, hi, float64(t2-t1)/1e6, float64(as.lastScanNS)/1e6, float64(qpc()-t2)/1e6, st)
	}
	return nil
}

// patchText scans and patches the text content that will be mapped at [lo,hi)
// and handles a syscall instruction that straddles one of its ends: 0x0f ends
// one range, 0x05 starts the next. Whichever range is mapped second turns the
// 0x05 into 0x0b (ud2, the debugger path) so that the pair is never executable.
// The caller holds as.mu.
//
// Text arrives in pieces, in any order, and a piece may begin in the middle of an
// instruction. The decoder needs the real instruction boundaries at the start, so:
//   - a piece mapped above one that is already there starts decoding in the bytes
//     the lower piece ended with (as.tails, at a real boundary when the lower piece
//     was decoded); only sites in the first bytes may still be unsure (zoneContext);
//   - a piece mapped with nothing below it is decoded from its first byte, and the
//     start of the original is kept (as.heads); when the piece below arrives,
//     reseam decodes the seam again and repatches what the guess got wrong.
//
// data are the data ranges of the piece (offsets in it, ADR 0029): they are decoded
// as nops (the kept head and tail bytes too) and no patch touches them.
func (as *addressSpace) patchText(content []byte, lo, hi uint64, ti textInfo) siteStats {
	data := ti.data
	saved := maskData(content, 0, data)
	defer unmaskData(content, 0, data, saved)
	as.jot(mTextData, lo)
	as.jot(mHeads, lo)
	as.jot(mTails, hi)
	as.jot(mTailExact, hi)
	as.jot(mEdges, lo)
	as.jot(mEdges, hi)
	if !ti.empty() {
		as.textData[lo] = ti
	} else {
		delete(as.textData, lo)
	}
	head := content[0] == 0x05
	from := 0
	if head && as.edges[lo].tail0f {
		from = 1 // the 0x05 belongs to a syscall that starts in the range below
	}
	var pre []byte
	exact := false
	if from == 0 {
		pre, exact = as.tails[lo], as.tailExact[lo]
	}
	tailRaw := append([]byte(nil), content[max(0, len(content)-tailKeep):]...)
	if len(pre) == 0 && from == 0 {
		as.heads[lo] = append([]byte(nil), content[:min(len(content), headKeep)]...)
	} else {
		delete(as.heads, lo)
	}
	buf, bufBase := content, lo
	if len(pre) > 0 {
		buf, bufBase = append(append([]byte(nil), pre...), content...), lo-uint64(len(pre))
	}
	zone := 0
	if len(pre) > 0 {
		if !exact {
			zone = zoneContext
		}
	} else if from == 0 {
		zone = zoneNoContext // the range may begin inside an instruction (the piece below may be mapped later)
	}
	// The unsure ranges of the piece, with the head of the piece above if it is
	// there (read before reseam drops it).
	u := ti.unsureCtx(len(pre), len(buf), as.heads[hi])
	// An %fs instruction that starts at the end of this piece and ends in the next
	// is neither piece's to patch: its first byte becomes int3 and the debugger
	// runs it (fsSplit) once the rest is there. In an unsure range (a table may
	// end there) it is left as it is: it faults like any %fs instruction there and
	// fsFault runs it, reading the whole instruction across the pieces.
	stop := len(buf)
	if as.p.fsVeneers && !ti.anon && (bytes.IndexByte(buf[max(from, len(buf)-14):], 0x64) >= 0 || bytes.IndexByte(buf[max(from, len(buf)-14):], 0x65) >= 0) {
		if p := splitFSAt(buf, as.p.scans.scan(buf, from, as.p.fsWant(), u.stops(len(buf))).end15); p >= 0 { // (patchCode finds the scan in the cache)
			stop = p
		}
	}
	var splitBytes []byte
	if stop < len(buf) {
		splitBytes = append([]byte(nil), buf[stop:]...)
	}
	keep, untrace := as.tracerBytes(buf, bufBase, keepData(len(pre), data, nil))
	st, scan := as.patchCode(buf, bufBase, from, len(pre), zone, stop, keep, u)
	untrace()
	if splitBytes != nil && u.contains(stop) {
		debugf("%%fs instruction split at the end of %#x in an unsure range: left as it is", hi)
	} else if splitBytes != nil {
		buf[stop] = 0xCC
		as.fsSplit[bufBase+uint64(stop)] = splitBytes
		as.jot(mFSSplit, bufBase+uint64(stop))
		debugf("%%fs instruction split at the end of %#x: starts at %#x", hi, bufBase+uint64(stop))
	}
	if len(pre) > 0 {
		copy(content, buf[len(pre):])
	}
	// The bytes the next piece decodes from: from the last instruction boundary at
	// least 16 bytes before the end if the decoder knows one, else the last bytes.
	tail0f := scan.tail0f
	if ti.walked && !u.inReach(len(buf)-1, len(buf)) {
		tail0f = false // (a 0x0f that no reached instruction starts is data)
	}
	tail, tailOK := tailRaw, false
	for _, b := range scan.tailB { // (descending)
		if c := b - len(pre) - (len(content) - len(tailRaw)); c >= 0 && len(tailRaw)-c >= 16 {
			tail, tailOK = tailRaw[c:], true
			break
		}
	}
	as.tails[hi], as.tailExact[hi] = tail, tailOK
	debugf("edges at %#x: head05 %v from %d tail0f %v", lo, head, from, scan.tail0f)
	lowE, highE := as.edges[lo], as.edges[hi]
	if head && lowE.tail0f {
		content[0] = 0x0B
		as.ud2Sites[lo-1] = true
		as.jot(mUD2, lo-1)
	}
	lowE.head05 = head
	highE.tail0f = tail0f
	as.edges[lo], as.edges[hi] = lowE, highE
	// The piece above was mapped first: decode the seam again. (Text that was cut by an
	// unmap has no kept start; a syscall across such a seam is handled by fixHead.)
	if h := as.heads[hi]; h != nil {
		if as.reseam(hi, h, tail, tailOK, tail0f && highE.head05) {
			highE.head05 = false
			as.edges[hi] = highE
		}
	}
	if tail0f && highE.head05 {
		if as.jr != nil {
			as.jr.inPlace = true // (fixHead patches in place what the relocation records do not describe)
		}
		if as.fixHead(hi) {
			as.ud2Sites[hi-1] = true
			as.jot(mUD2, hi-1)
			highE.head05 = false
			as.edges[hi] = highE
		}
	}
	return st
}

const (
	headKeep = 576 // bytes of a piece's original start kept for reseam
	tailKeep = 128 // bytes of a piece's original end kept for the piece above
)

// edge records, for an address where two ranges meet, what the range ending
// there ends with (tail0f) and the range starting there begins with (head05).
type edge struct{ tail0f, head05 bool }

// reseam repatches the start of the piece mapped at lo, which was patched before the
// piece below it (ending in tail) was known, so decoded from a guess at where its
// first instruction begins. It decodes the seam again with the real bytes below, finds
// where the guessed instruction boundaries (orig decoded from its first byte, as
// patchText did) stop differing from the real ones, puts the original bytes back over
// every patch that touches the part before that point, and patches that part again
// from the real decoding. straddle: a syscall begins in the last byte below (0x0f) and
// ends in the first byte of the piece (0x05); that byte becomes 0x0b. It reports
// whether that byte was handled. The caller holds as.mu.
func (as *addressSpace) reseam(lo uint64, orig, tail []byte, exact, straddle bool) bool {
	delete(as.heads, lo)
	as.jot(mHeads, lo)
	n := len(orig)
	// The real boundaries and the guessed ones, as offsets in the piece.
	// The decoders force the boundaries of the unsure ranges as patchText did.
	ti := as.textData[lo]
	real := map[int]bool{}
	pb := append(append([]byte(nil), tail...), orig...)
	for _, x := range decodeRange(pb, 0, len(pb), nil, ti.unsureCtx(len(tail), 0, nil).stops(len(pb))) {
		if x.off >= len(tail) {
			real[x.off-len(tail)] = true
		}
	}
	guess := map[int]bool{}
	for _, x := range decodeRange(orig, 0, n, nil, ti.unsureCtx(0, 0, nil).stops(n)) {
		guess[x.off] = true
	}
	last := -1 // the last offset where the two disagree
	for p := 0; p < n-32; p++ {
		if real[p] != guess[p] {
			last = p
		}
	}
	if last < 0 {
		return false // the same instructions: nothing was wrong
	}
	end := -1 // the first boundary after the last disagreement
	for p := last + 1; p < n-32; p++ {
		if guess[p] {
			end = p
			break
		}
	}
	if end < 0 {
		debugf("reseam %#x: the decodings never agree in %d bytes", lo, n)
		return false
	}
	v := as.findView(lo)
	if v == nil || v.priv == nil || v.raw || v.hi < lo+uint64(n) {
		debugf("reseam %#x: the piece is not in one private view", lo)
		return false
	}
	cur, ok := as.readStub(lo, n)
	if !ok {
		return false
	}
	// The kept bytes have the piece's data as nops (patchText): so do these.
	data := ti.data
	raw := append([]byte(nil), cur...)
	maskData(cur, 0, data)
	// Patches are the bytes that differ from the original: runs of them. Every run
	// that touches [0,end) goes back to the original in full, and everything up to its
	// end is patched again.
	type run struct{ lo, hi int }
	var runs []run
	for i := 0; i < n; i++ {
		if cur[i] != orig[i] {
			j := i
			for j < n && cur[j] != orig[j] {
				j++
			}
			runs = append(runs, run{i, j})
			i = j
		}
	}
	for changed := true; changed; {
		changed = false
		for _, r := range runs {
			if r.lo < end && r.hi > end {
				end, changed = r.hi, true
			}
		}
	}
	if end+64 > n {
		debugf("reseam %#x: the repatched part (%d bytes) reaches the end of the kept bytes", lo, end)
		return false
	}
	var keep []rng
	for _, r := range runs {
		if r.lo >= end {
			keep = append(keep, rng{uint64(len(tail) + r.lo), uint64(len(tail) + r.hi)})
		}
	}
	as.purgeSites(lo, lo+uint64(end))
	if !ti.empty() {
		as.textData[lo] = ti // (the piece stays)
		as.jot(mTextData, lo)
	}
	buf := append(append([]byte(nil), tail...), orig...)
	zone := 0
	if !exact {
		zone = zoneContext
	}
	keep, untrace := as.tracerBytes(buf, lo-uint64(len(tail)), keepData(len(tail), data, keep))
	rst, _ := as.patchCode(buf, lo-uint64(len(tail)), 0, len(tail), zone, len(tail)+end, keep, ti.unsureCtx(len(tail), len(tail)+int(v.hi-lo), nil))
	untrace()
	debugf("reseam %#x: tail % x | head % x | patched %+v exact %v", lo, tail[max(0, len(tail)-16):], orig[:24], rst, exact)
	fix := append([]byte(nil), buf[len(tail):len(tail)+end]...)
	for _, r := range data {
		if int(r.lo) < end {
			copy(fix[r.lo:min(int(r.hi), end)], raw[r.lo:])
		}
	}
	if straddle {
		fix[0] = 0x0B
		as.ud2Sites[lo-1] = true
		as.jot(mUD2, lo-1)
	}
	if err := as.writeText(v, lo, fix); err != nil {
		debugf("reseam %#x: %v", lo, err)
		return straddle
	}
	debugf("reseam %#x: the first %d bytes were decoded wrongly (disagreement up to %d); patched again", lo, end, last)
	return straddle
}

// fixHead handles the range mapped at a whose first byte (0x05) completes a
// syscall instruction that starts in the range below, which was mapped later:
// the first byte becomes 0x0b (ud2) and, because the sweep over the range began
// at the wrong offset, the rest is scanned again from offset 1 and the private
// text updated in place.
func (as *addressSpace) fixHead(a uint64) bool {
	v := as.findView(a)
	if v == nil || v.priv == nil || v.raw || v.lo != a {
		return false
	}
	buf, ok := as.readStub(v.lo, int(v.hi-v.lo))
	if !ok {
		return false
	}
	orig := append([]byte(nil), buf...)
	ti := as.textData[a]
	data := ti.data
	saved := maskData(buf, 0, data)
	as.patchCode(buf, v.lo, 1, 0, 0, len(buf), keepData(0, data, nil), ti.unsureCtx(0, len(buf), nil))
	unmaskData(buf, 0, data, saved)
	buf[0] = 0x0B
	if err := as.ownPriv(v); err != nil {
		debugf("fixHead: %v", err)
		return false
	}
	as.jotViews(v)
	off := v.off
	base := off &^ 0xFFFF
	n := off - base + uint64(len(buf))
	m, err := call(pMapViewOfFile, v.priv.h, fileMapWrite, uintptr(base>>32), uintptr(base&0xFFFFFFFF), uintptr(n))
	if err != nil {
		debugf("fixHead: %v", err)
		return false
	}
	dst := unsafe.Slice((*byte)(ptr(m+uintptr(off-base))), len(buf))
	for i := range buf {
		if buf[i] != orig[i] {
			dst[i] = buf[i]
		}
	}
	pUnmapViewOfFile.Call(m)
	return true
}

// writeText overwrites text that is mapped at addr in the private view v.
func (as *addressSpace) writeText(v *view, addr uint64, b []byte) error {
	if err := as.ownPriv(v); err != nil {
		return err
	}
	as.jotViews(v)
	off := v.off + (addr - v.lo)
	base := off &^ 0xFFFF
	m, err := call(pMapViewOfFile, v.priv.h, fileMapWrite, uintptr(base>>32), uintptr(base&0xFFFFFFFF), uintptr(off-base+uint64(len(b))))
	if err != nil {
		return err
	}
	copy(unsafe.Slice((*byte)(ptr(m+uintptr(off-base))), len(b)), b)
	pUnmapViewOfFile.Call(m)
	return nil
}

// sizeClass names the size class of a text piece in the counters: relocation
// (bigText) once applied only to large pieces.
func sizeClass(lo, hi uint64) string {
	if hi-lo >= bigText {
		return ", 64 KiB and up"
	}
	return ", under 64 KiB"
}
