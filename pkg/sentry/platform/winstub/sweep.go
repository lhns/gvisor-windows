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

//go:build amd64

package winstub

import (
	"bytes"
	"fmt"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/x86asm"
	"gvisor.dev/gvisor/pkg/sentry/profkeys"
)

// ---- scanning -------------------------------------------------------------------

// The sweep (ADR 0027) decodes the text once, in chunks on several goroutines,
// and keeps only what the patcher needs: the sites with their windows and a
// bitmap of branch targets. A chunk after the first starts decoding at its first
// byte, usually inside an instruction; its decoding meets the true stream within
// a few instructions. So a chunk emits sites and targets only from its
// scanHead-th instruction on and keeps the instructions before (head); the join
// decodes serially from where the previous chunk ended until it meets the head,
// and runs that stretch through a sink of its own. A chunk that does not meet
// its head in time sends the whole text through the serial sweep.
var (
	scanMinChunk = 128 << 10
	scanHead     = 64
)

// stopCursor walks the sorted forced boundaries (offsets) of a decode with
// increasing offsets. With none it costs a length test.
type stopCursor struct {
	s []int
	i int
}

func newStopCursor(stops []int, at int) stopCursor {
	return stopCursor{stops, sort.SearchInts(stops, at+1)}
}

// atStop reports whether off is a boundary (call it before cross for the same off).
func (c *stopCursor) atStop(off int) bool {
	if len(c.s) == 0 {
		return false
	}
	for c.i < len(c.s) && c.s[c.i] < off {
		c.i++
	}
	return c.i < len(c.s) && c.s[c.i] == off
}

// cross returns the boundary b with off < b < next, if there is one: the
// instruction [off,next) runs over where the decoder must resume.
func (c *stopCursor) cross(off, next int) (int, bool) {
	if len(c.s) == 0 {
		return 0, false
	}
	for c.i < len(c.s) && c.s[c.i] <= off {
		c.i++
	}
	if c.i < len(c.s) && c.s[c.i] < next {
		return c.s[c.i], true
	}
	return 0, false
}

// decodeRange decodes code linearly from from to end (instructions that start
// before end), skipping bytes that do not decode. An instruction that runs over a
// boundary of stops is dropped and decoding resumes at the boundary.
func decodeRange(code []byte, from, end int, list []ins, stops []int) []ins {
	sc := newStopCursor(stops, from)
	for off := from; off < end; {
		x, next, ok := step(code, off)
		if b, cut := sc.cross(off, next); cut {
			off = b
			continue
		}
		if ok {
			list = append(list, x)
		}
		off = next
	}
	return list
}

// sink takes the instructions of one stretch of the stream in order. Those fed
// with emit set it owns: it sets their branch targets in the bitmap and makes
// scan sites of them (their windows may reach into the instructions around).
type sink struct {
	code   []byte
	wantFS fsWant
	tgt    []uint64 // shared by the sinks of a sweep (atomic)
	ring   [7]ins
	emits  [7]bool
	deads  [7]int // the dead run each instruction of ring is in (scanSite.dead)
	dead   int    // where the current run after an unconditional jump began, -1 if none
	n      int
	sites  []scanSite
	// Of the emitted instructions: the last ones (context for the next stretch),
	// the starts in the last 64 bytes, the last end at most 15 bytes before the end.
	last  []ins
	tailB []int
	end15 int
	// The current run of nop padding and the runs found (%fs scans).
	padOff, padN int
	pads         []padRun
	// Instructions decoded by the fast path (ADR 0068) and by step.
	nFast, nStep int
}

// padFeed follows the runs of nop padding of the emitted instructions.
func (k *sink) padFeed(x ins) {
	b := k.code[x.off:]
	nop := x.op == x86asm.NOP && !(len(b) >= 3 && b[0] == 0xF3 && b[1] == 0x0F && b[2] == 0x1E) // (endbr starts a function)
	if nop && k.padN > 0 && k.padOff+k.padN == x.off {
		k.padN += x.n
		return
	}
	k.padEnd()
	if nop {
		k.padOff, k.padN = x.off, x.n
	}
}

func (k *sink) padEnd() {
	if k.padN >= padMin {
		k.pads = append(k.pads, padRun{off: k.padOff, n: k.padN})
	}
	k.padN = 0
}

func (k *sink) count(fast bool) {
	if fast {
		k.nFast++
	} else {
		k.nStep++
	}
}

func (k *sink) mark(a int) {
	atomic.OrUint64(&k.tgt[a/64], 1<<(a%64))
}

func (k *sink) feed(x ins, emit bool) {
	i := k.n
	k.ring[i%7], k.emits[i%7], k.deads[i%7] = x, emit, k.dead
	k.n++
	live := k.dead < 0
	switch x.op {
	case x86asm.JMP, x86asm.RET, x86asm.LRET, x86asm.IRET, x86asm.IRETD, x86asm.IRETQ:
		k.dead = x.off + x.n
	case x86asm.NOP:
		k.dead = -1 // (padding: what follows is aligned, a function or a block)
	case x86asm.INT:
		if k.code[x.off] == 0xCC {
			k.dead = -1 // (int3 padding)
		}
	}
	if emit {
		if k.wantFS != fsNone {
			k.padFeed(x)
		}
		if x.hasTgt && x.tgt >= 0 && x.tgt < len(k.code) {
			k.mark(x.tgt)
			if w := (len(k.code) + 63) / 64; len(k.tgt) == 3*w {
				atomic.OrUint64(&k.tgt[w+x.tgt/64], 1<<(x.tgt%64))
				if live {
					// (a branch decoded in the bytes after a jump proves nothing:
					// ASCII letters r to y decode as jcc)
					atomic.OrUint64(&k.tgt[2*w+x.tgt/64], 1<<(x.tgt%64))
				}
			}
		}
		// The instruction after padding, a return or an unconditional jump is probably the
		// entry of a function that other ranges call (Debian's __read_nocancel begins after
		// 10 bytes of nop padding; a window across the padding made the call land in the
		// jump's filler and skip the syscall). Only branches inside the range are seen
		// above, so these count as targets too.
		if i > 0 {
			switch p := k.ring[(i-1)%7]; p.op {
			case x86asm.NOP, x86asm.RET, x86asm.JMP, x86asm.LRET, x86asm.IRET:
				if p.off+p.n == x.off && x.off < len(k.code) {
					k.mark(x.off)
				}
			}
		}
		if len(k.last) == 3 {
			copy(k.last, k.last[1:])
			k.last = k.last[:2]
		}
		k.last = append(k.last, x)
		if x.off >= len(k.code)-64 {
			k.tailB = append(k.tailB, x.off)
		}
		if e := x.off + x.n; e <= len(k.code)-15 {
			k.end15 = max(k.end15, e)
		}
	}
	if c := i - 3; c >= 0 {
		k.site(c, i)
	}
}

// flush makes the sites of the last instructions fed, whose windows end early.
func (k *sink) flush() {
	k.padEnd()
	for c := max(0, k.n-3); c < k.n; c++ {
		k.site(c, k.n-1)
	}
}

// site makes the scan site of instruction c if it is one and emitted; its window
// reaches up to instruction hi.
func (k *sink) site(c, hi int) {
	x := &k.ring[c%7]
	if !k.emits[c%7] || x.op != x86asm.SYSCALL && !(k.wantFS != fsNone && (x.cls == clsFS || x.cls == clsFSBad)) {
		return
	}
	if k.wantFS == fsUnproven && x.cls == clsFS && fsFaultsWithoutBase(k.code[x.off:x.off+x.n]) {
		return // (native mode leaves it as it is: kept out of the cached result)
	}
	lo := max(0, c-3)
	site := scanSite{off: x.off, n: hi - lo + 1, s: c - lo, fs: x.op != x86asm.SYSCALL, dead: k.deads[c%7]}
	for j := lo; j <= hi; j++ {
		// (decoded again by step: the fast path fills in only what the sweep reads)
		w := k.ring[j%7]
		if y, _, ok := step(k.code, w.off); ok && y.n == w.n {
			w = y
		} else if fastScanMode == fastScanCheck {
			panic(fmt.Sprintf("winstub: a window member at %#x (%d bytes) decodes again as %v %d bytes", w.off, w.n, ok, y.n))
		}
		site.win[j-lo] = w
	}
	if site.fs {
		siteEffects(k.code, site.win[:site.n])
	}
	k.sites = append(k.sites, site)
}

// chunkScan is what the sweep of one chunk [lo,hi) leaves.
type chunkScan struct {
	sink
	head    []ins // the first scanHead+3 instructions (chunks after the first)
	enough  bool  // it decoded that many before hi
	lastEnd int   // where its last emitted instruction ends (-1: none)
}

// sweepChunk decodes [lo,hi) and the 3 instructions after it (the windows of
// the sites at its end), emitting from instruction emitFrom on.
func sweepChunk(code []byte, tgt []uint64, wantFS fsWant, lo, hi, emitFrom int, stops []int) *chunkScan {
	c := &chunkScan{sink: sink{code: code, wantFS: wantFS, tgt: tgt, end15: -1, dead: -1}, lastEnd: -1}
	after := 0
	sc := newStopCursor(stops, lo)
	for off := lo; off < len(code) && after < 3; {
		x, next, ok, fast := sweepStep(code, off)
		c.count(fast)
		if sc.atStop(off) {
			c.dead = -1 // (a stop starts code an FDE covers)
		}
		if b, cut := sc.cross(off, next); cut {
			off, c.dead = b, -1 // (a stop starts code an FDE covers)
			continue
		}
		off = next
		if !ok {
			continue
		}
		if x.off >= hi {
			after++
			c.feed(x, false)
			continue
		}
		i := c.n
		if emitFrom > 0 && i < emitFrom+3 {
			c.head = append(c.head, x)
		}
		c.feed(x, i >= emitFrom)
		if i >= emitFrom {
			c.lastEnd = x.off + x.n
		}
	}
	c.flush()
	c.enough = emitFrom == 0 || len(c.head) == emitFrom+3 && c.head[emitFrom+2].off < hi
	return c
}

// joinChunk decodes serially from where the stream before chunk c ended (prev)
// until it meets c's head, and makes the sites and targets of that stretch and
// of the head. false: they did not meet within the head.
func joinChunk(code []byte, tgt []uint64, wantFS fsWant, prev, c *chunkScan, stops []int) (*sink, bool) {
	h := scanHead
	if !c.enough || len(prev.last) < 3 || prev.lastEnd < 0 {
		return nil, false
	}
	k := &sink{code: code, wantFS: wantFS, tgt: tgt, end15: -1, dead: -1}
	for _, x := range prev.last {
		k.feed(x, false)
	}
	pos := prev.lastEnd
	sc := newStopCursor(stops, pos)
	j := 0
	for {
		j = sort.Search(len(c.head), func(i int) bool { return c.head[i].off >= pos })
		if j > h-3 {
			return nil, false
		}
		if c.head[j].off == pos {
			break
		}
		x, next, ok, fast := sweepStep(code, pos)
		k.count(fast)
		if sc.atStop(pos) {
			k.dead = -1
		}
		if b, cut := sc.cross(pos, next); cut {
			pos, k.dead = b, -1
			continue
		}
		pos = next
		if ok {
			k.feed(x, true)
		}
	}
	for i := j; i < len(c.head); i++ {
		k.feed(c.head[i], i < h)
	}
	k.padEnd()
	return k, true
}

// scanText finds every syscall instruction in code (decoded from from on) and
// its surroundings, and, with wantFS, every %fs instruction.
//
// stops (sorted offsets, or nil) are where the decoder resumes: the start of the
// code after a range that no FDE covers. The end of a table there can decode as a
// long instruction that runs on into the next function and swallows its first
// instructions, a real syscall or %fs load among them; an instruction that runs
// over a stop is dropped and decoding goes on at the stop. A guest can put an FDE
// start in the middle of an instruction to drop a real syscall from the sweep; it
// then runs unpatched and the tripwire ends it (the trust level of ADR 0042).
func scanText(code []byte, from int, wantFS bool, stops []int) *scanResult {
	w := fsNone
	if wantFS {
		w = fsAll
	}
	return scanTextWant(code, from, w, stops)
}

// fsWant is which %fs instructions a scan reports as sites.
type fsWant uint8

const (
	fsNone     fsWant = iota
	fsAll             // every one (rewrite mode)
	fsUnproven        // all but those a zero base provably faults on (fsFaultsWithoutBase): native mode, ADR 0058
)

// scanTextWant is scanText with the %fs sites chosen by w.
func scanTextWant(code []byte, from int, wantFS fsWant, stops []int) *scanResult {
	r := &scanResult{}
	for i := 0; i+1 < len(code); i++ {
		if code[i] == 0x0F && code[i+1] == 0x05 {
			r.pairs++
		}
	}
	if r.pairs == 0 && (len(code) == 0 || code[len(code)-1] != 0x0F) &&
		(wantFS == fsNone || bytes.IndexByte(code, 0x64) < 0 && bytes.IndexByte(code, 0x65) < 0) {
		// (No %fs prefix byte means no %fs instruction. This skips little whole
		// text, measured none of a library, but lazily patched pages, 5-19%.)
		r.end15 = from
		return r
	}
	n := len(code) - from
	workers := min(runtime.GOMAXPROCS(0), n/scanMinChunk)
	var sinks []*sink
	// The branch targets; for %fs scans a second third holds those of direct
	// branches alone (padRun.inner: the instruction after a nop counts as a target
	// too, and padding is nops), and the last third those of direct branches outside
	// the bytes after an unconditional jump (scanSite.dead).
	words := (len(code) + 63) / 64
	tgt := make([]uint64, words, 3*words)
	if wantFS != fsNone {
		tgt = tgt[:3*words]
	}
	if workers >= 2 && scanHead >= 3 {
		cs := (n + workers - 1) / workers
		chunks := make([]*chunkScan, workers)
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				lo, hi := from+w*cs, from+min((w+1)*cs, n)
				emitFrom := 0
				if w > 0 {
					emitFrom = scanHead
				}
				chunks[w] = sweepChunk(code, tgt, wantFS, lo, hi, emitFrom, stops)
			}(w)
		}
		wg.Wait()
		sinks = append(sinks, &chunks[0].sink)
		for w := 1; w < workers && sinks != nil; w++ {
			k, ok := joinChunk(code, tgt, wantFS, chunks[w-1], chunks[w], stops)
			if !ok {
				sinks = nil
				break
			}
			sinks = append(sinks, k, &chunks[w].sink)
		}
		if sinks == nil {
			clear(tgt) // (a chunk that never met the stream marked targets of its own)
		}
	}
	if sinks == nil {
		sinks = []*sink{&sweepChunk(code, tgt, wantFS, from, len(code), 0, stops).sink}
	}
	r.end15 = from
	var lastStart, end = -1, from
	var nFast, nStep int64
	for _, k := range sinks {
		nFast, nStep = nFast+int64(k.nFast), nStep+int64(k.nStep)
		r.sites = append(r.sites, k.sites...)
		r.pads = append(r.pads, k.pads...)
		r.end15 = max(r.end15, k.end15)
		if m := len(k.last); m > 0 && k.last[m-1].off > lastStart {
			lastStart, end = k.last[m-1].off, k.last[m-1].off+k.last[m-1].n
		}
		for i := len(k.tailB) - 1; i >= 0; i-- {
			r.tailB = append(r.tailB, k.tailB[i])
		}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(r.tailB)))
	// (the decoder may or may not report a lone 0x0f as an instruction)
	r.tail0f = len(code) > 0 && (end == len(code)-1 || lastStart == len(code)-1) && code[len(code)-1] == 0x0F
	for i := range r.pads {
		p := &r.pads[i]
		for a := p.off + 1; a < p.off+p.n && !p.inner; a++ {
			p.inner = tgt[words+a/64]&(1<<(a%64)) != 0
		}
	}
	for i := range r.sites {
		s := &r.sites[i]
		for k := 0; k < s.n; k++ {
			a := s.win[k].off
			s.tgt[k] = a < len(code) && tgt[a/64]&(1<<(a%64)) != 0
		}
		// A direct branch from reached code into the run after the jump reaches the
		// site. (Not the first third: it also marks the instruction right after a
		// jump, which is where data after a jump starts.)
		if s.dead >= 0 && (!s.fs || len(tgt) < 3*words || directTargetIn(tgt[2*words:], s.dead, s.off)) {
			s.dead = -1
		}
	}
	if profkeys.On {
		profkeys.Add("winstub scan: instructions decoded by the fast path", nFast, 0)
		profkeys.Add("winstub scan: instructions decoded by x86asm (step)", nStep, 0)
	}
	return r
}

// directTargetIn reports whether a bit of the bitmap bm is set for a byte in [lo,hi].
func directTargetIn(bm []uint64, lo, hi int) bool {
	for a := lo; a <= hi; {
		w := bm[a/64] >> (a % 64)
		if n := min(64-a%64, hi-a+1); n < 64 {
			w &= 1<<n - 1
		}
		if w != 0 {
			return true
		}
		a += 64 - a%64
	}
	return false
}

// splitFSAt reports whether the last bytes of code are the start of a
// %fs-prefixed instruction that continues in the next piece of text, and where it
// starts (-1 if not). The decoder cannot see such an instruction in either piece.
// The bytes are decoded again from pos, an instruction boundary at least 15
// bytes before the end (scanResult.end15), padded with zeros so that the
// decoder can tell how long the last instruction is.
func splitFSAt(code []byte, pos int) int {
	for pos < len(code) {
		padded := append(append(make([]byte, 0, len(code)-pos+15), code[pos:]...), make([]byte, 15)...)
		n := insnLen(padded)
		if n == 0 {
			pos++
			continue
		}
		if pos+n > len(code) {
			if hasFSPrefix(code[pos:]) {
				return pos
			}
			return -1
		}
		pos += n
	}
	return -1
}

// hasFSPrefix reports whether the instruction at the start of b has an %fs or %gs
// segment prefix among its legacy prefixes.
func hasFSPrefix(b []byte) bool {
	for i := 0; i < len(b) && i < 14; i++ {
		switch c := b[i]; {
		case c == 0x64 || c == 0x65:
			return true
		case c == 0x66 || c == 0x67 || c == 0xF0 || c == 0xF2 || c == 0xF3 || c == 0x2E || c == 0x36 || c == 0x3E || c == 0x26 || c >= 0x40 && c <= 0x4F:
		default:
			return false
		}
	}
	return false
}

// hasFSOnlyPrefix is hasFSPrefix without the %gs ones: the %fs-base repair and census
// code (native mode, ADR 0058, 0075) must not take a %gs access for a lost %fs base.
func hasFSOnlyPrefix(b []byte) bool { return hasFSPrefix(b) && !hasGSPrefix(b) }

// countGSInsns counts the %gs-prefixed instructions with a memory operand that
// start in b: a byte prefilter for 0x65, then the decoder at each candidate. b is
// not decoded from an instruction boundary, so the count is approximate (a 0x65 in
// an immediate or in data may count); the caller only reports it (ADR 0086).
func countGSInsns(b []byte) int {
	n := 0
	for i := 0; i < len(b); i++ {
		j := bytes.IndexByte(b[i:], 0x65)
		if j < 0 {
			break
		}
		i += j
		x, _, ok := step(b[i:min(len(b), i+16)], 0)
		if ok && (x.cls == clsFS || x.cls == clsFSBad) && hasGSPrefix(b[i:i+x.n]) {
			n++
			i += x.n - 1
		}
	}
	return n
}
