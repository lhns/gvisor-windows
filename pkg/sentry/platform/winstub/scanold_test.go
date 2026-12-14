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
	"runtime"
	"sort"
	"sync"

	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/x86asm"
)

// The text sweep as it was before the one-pass sweep (ADR 0027): the whole
// instruction list, decoded in chunks and joined. TestScanDifferential compares
// the two. It takes no stops, so the decoder resync of ADR 0046 is not
// compared here; TestScanStops and TestScanStopsChunks cover it.

// decodeRange decodes code linearly from from to end (instructions that start
// before end), skipping bytes that do not decode.
func decodeRangeOld(code []byte, from, end int, list []ins) []ins {
	for from < end {
		var done bool
		list, from, done = decodeRangeSafeOld(code, from, end, list)
		if !done {
			from++ // the decoder panicked here (a truncated instruction at the end of the range)
		}
	}
	return list
}

// decodeRangeSafeOld is decodeRange up to a panic of the decoder; it returns the
// offset of the instruction being decoded and false in that case.
func decodeRangeSafeOld(code []byte, from, end int, list []ins) (res []ins, at int, done bool) {
	off := from
	defer func() {
		if r := recover(); r != nil {
			res, at, done = list, off, false
		}
	}()
	for off < end {
		// CET instructions (endbr64 and endbr32 among them): the decoder reads them as other
		// instructions of other lengths
		if n := cetLen(code[off:min(len(code), off+16)]); n > 0 && off+n <= len(code) {
			list = append(list, ins{off: off, n: n, op: x86asm.NOP, cls: clsOK})
			off += n
			continue
		}
		inst, err := x86asm.Decode(code[off:], 64)
		if err == nil && off+inst.Len > len(code) {
			err = errTruncated // (a truncated instruction at the end of the range)
		}
		if err != nil || inst.Len == 0 {
			// The decoder knows no BMI/VEX instruction of this kind, but an %fs
			// access needs a patch whatever it is.
			if n := fsVexLen(code[off:min(len(code), off+16)]); n > 0 {
				list = append(list, ins{off: off, n: n, cls: clsFS})
				off += n
				continue
			}
			// Instructions it does not know (BMI, mask registers, CET) have a length
			// that follows from the encoding; skipping bytes instead would read the
			// middle of them as other instructions and swallow the next ones.
			if n, ripRel := unknownLen(code[off:min(len(code), off+16)]); n > 0 && off+n <= len(code) {
				x := ins{off: off, n: n, cls: clsOK}
				if ripRel {
					x.cls = clsNever
				}
				list = append(list, x)
				off += n
				continue
			}
			off++
			continue
		}
		x := ins{off: off, n: inst.Len, op: inst.Op}
		classify(inst, code[off:off+inst.Len], &x)
		if x.cls != clsFS && x.cls != clsFSBad {
			// (an %fs-prefixed VEX instruction the decoder reads as something else)
			if n := fsVexLen(code[off:min(len(code), off+16)]); n > 0 {
				list = append(list, ins{off: off, n: n, cls: clsFS})
				off += n
				continue
			}
		}
		if rel, ok := inst.Args[0].(x86asm.Rel); ok {
			x.hasTgt, x.tgt = true, off+inst.Len+int(rel)
		}
		list = append(list, x)
		off += inst.Len
	}
	return list, off, true
}

// decodeAll is the linear sweep over the whole range, split over several
// goroutines: every chunk after the first is decoded from its start, which is
// usually not an instruction boundary; the results are joined where a later
// chunk's decoding agrees with the true stream (it almost always does within a few
// instructions), and the stream is decoded serially until then.
func decodeAllOld(code []byte) []ins {
	const minChunk = 128 << 10
	workers := min(runtime.GOMAXPROCS(0), len(code)/minChunk)
	if workers < 2 {
		return decodeRangeOld(code, 0, len(code), make([]ins, 0, len(code)/4))
	}
	cs := (len(code) + workers - 1) / workers
	parts := make([][]ins, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			lo, hi := w*cs, min((w+1)*cs, len(code))
			parts[w] = decodeRangeOld(code, lo, hi, make([]ins, 0, cs/3))
		}(w)
	}
	wg.Wait()
	// The joined list is allocated once: growing it by append copied it several
	// times, most of the Sentry's heap peak at the engine's first execs
	// (docs/results/1v-engine-memory.md).
	total := 0
	for _, p := range parts {
		total += len(p)
	}
	list := append(make([]ins, 0, total+64), parts[0]...)
	parts[0] = nil
	pos := 0
	if n := len(list); n > 0 {
		pos = list[n-1].off + list[n-1].n
	}
	for w := 1; w < workers; w++ {
		end := min((w+1)*cs, len(code))
		part := parts[w]
		for pos < end {
			i := sort.Search(len(part), func(i int) bool { return part[i].off >= pos })
			if i < len(part) && part[i].off == pos {
				list = append(list, part[i:]...)
				last := part[len(part)-1]
				pos = last.off + last.n
				parts[w] = nil
				break
			}
			one := decodeRangeOld(code, pos, pos+1, nil)
			if len(one) == 0 {
				pos++
				continue
			}
			list = append(list, one[0])
			pos += one[0].n
		}
	}
	return list
}

// scanText finds every syscall instruction in code and its surroundings, and,
// with wantFS, every %fs instruction.
func scanTextOld(code []byte, from int, wantFS bool) *scanResult {
	r := &scanResult{}
	for i := 0; i+1 < len(code); i++ {
		if code[i] == 0x0F && code[i+1] == 0x05 {
			r.pairs++
		}
	}
	if !wantFS && r.pairs == 0 && (len(code) == 0 || code[len(code)-1] != 0x0F) {
		r.end15 = from
		return r
	}
	list := decodeAllOld(code[from:])
	for i := range list {
		list[i].off += from
		list[i].tgt += from
	}
	end, lastStart := from, -1
	if n := len(list); n > 0 {
		end, lastStart = list[n-1].off+list[n-1].n, list[n-1].off
	}
	r.end15 = from // (splitFSAt's start, as it found it in the list)
	for i := len(list) - 1; i >= 0; i-- {
		if list[i].off+list[i].n <= len(code)-15 {
			r.end15 = max(from, list[i].off+list[i].n)
			break
		}
	}
	for i := len(list) - 1; i >= 0 && list[i].off >= len(code)-64; i-- {
		r.tailB = append(r.tailB, list[i].off)
	}
	// (the decoder may or may not report a lone 0x0f as an instruction)
	r.tail0f = len(code) > 0 && (end == len(code)-1 || lastStart == len(code)-1) && code[len(code)-1] == 0x0F
	isTgt := make([]uint64, (len(code)+63)/64)
	for _, x := range list {
		if x.hasTgt && x.tgt >= 0 && x.tgt < len(code) {
			isTgt[x.tgt/64] |= 1 << (x.tgt % 64)
		}
	}
	// The instruction after padding, a return or an unconditional jump is probably the
	// entry of a function that other ranges call (Debian's __read_nocancel begins after
	// 10 bytes of nop padding; a window across the padding made the call land in the
	// jump's filler and skip the syscall). Only branches inside the range are seen
	// above, so these count as targets too.
	for i := 1; i < len(list); i++ {
		switch list[i-1].op {
		case x86asm.NOP, x86asm.RET, x86asm.JMP, x86asm.LRET, x86asm.IRET:
			if list[i-1].off+list[i-1].n == list[i].off && list[i].off < len(code) {
				isTgt[list[i].off/64] |= 1 << (list[i].off % 64)
			}
		}
	}
	for s, x := range list {
		isFS := x.cls == clsFS || x.cls == clsFSBad
		if x.op != x86asm.SYSCALL && !(wantFS && isFS) {
			continue
		}
		lo, hi := max(0, s-3), min(len(list)-1, s+3)
		site := scanSite{off: x.off, n: hi - lo + 1, s: s - lo, fs: x.op != x86asm.SYSCALL}
		for k := lo; k <= hi; k++ {
			site.win[k-lo] = list[k]
			site.tgt[k-lo] = list[k].off < len(code) && isTgt[list[k].off/64]&(1<<(list[k].off%64)) != 0
		}
		if site.fs {
			siteEffects(code, site.win[:site.n])
		}
		r.sites = append(r.sites, site)
	}
	return r
}

// splitFSAt reports whether the last bytes of code are the start of a
// %fs-prefixed instruction that continues in the next piece of text, and where it
// starts (-1 if not). The decoder cannot see such an instruction in either piece.
// The bytes are decoded again from an instruction boundary, padded with zeros so
// that the decoder can tell how long the last instruction is.
func splitFSAtOld(code []byte, list []ins, from int) int {
	pos := from
	for i := len(list) - 1; i >= 0; i-- {
		if list[i].off+list[i].n <= len(code)-15 {
			pos = list[i].off + list[i].n
			break
		}
	}
	pos = max(pos, from)
	for pos < len(code) {
		padded := append(append(make([]byte, 0, len(code)-pos+15), code[pos:]...), make([]byte, 15)...)
		n := 0
		func() {
			defer func() { recover() }()
			if inst, err := x86asm.Decode(padded, 64); err == nil {
				n = inst.Len
			}
		}()
		if n == 0 {
			n = fsVexLen(padded[:min(len(padded), 16)])
		}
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
