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
	"fmt"
	"slices"
	"strings"

	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/x86asm"
)

// FSClassCount counts %fs instructions by how a patch can reach them.
type FSClassCount struct {
	Direct int // the instruction itself is long enough for the jump
	Window int // shorter, but a window of neighbouring instructions fits
	Pin    int // only a 7-byte window through a pinned slot fits (ADR 0026)
	None   int // none
}

// FSReport is the result of ScanFS.
type FSReport struct {
	Total     int          // %fs memory instructions
	Unsupp    int          // of those, in an encoding the rewrite does not handle
	Rip       int          // supported ones whose best window relocates a rip-relative load
	Near, Far FSClassCount // jump rel32 (5 bytes), jump through a low slot (7 bytes)
	Native    int          // left native in native mode: a lost base faults (fsFaultsWithoutBase, ADR 0058)
	IE        int          // rewritten in native mode, but %fs:(%reg) right after a rip-relative load of reg (initial-exec TLS)
	Relaxed   int          // left native in native mode: relaxed initial-exec TLS (fsRelaxedFaults)
	GOT       int          // left native in native mode: initial-exec TLS through a GOT slot with an R_X86_64_TPOFF64 relocation (fsGotFaults)
}

// fsSite is one %fs instruction of the scan of a piece of code with its decoded
// neighbourhood, for the audits below.
type fsSite struct {
	x   ins    // the %fs instruction
	s   int    // its index in win
	win []ins  // the instructions around it
	tgt []bool // which of them are branch targets
	bad bool   // an encoding the rewrite does not handle
}

// fsSites returns the %fs sites of code, in order.
func fsSites(code []byte) []fsSite {
	var out []fsSite
	scan := scanText(code, 0, true, nil)
	for i := range scan.sites {
		site := &scan.sites[i]
		if !site.fs {
			continue
		}
		x := site.win[site.s]
		out = append(out, fsSite{x: x, s: site.s, win: site.win[:site.n], tgt: site.tgt[:site.n], bad: x.cls == clsFSBad})
	}
	return out
}

// fsPlan is what the patcher can do for an %fs site with a jump of minLen bytes.
type fsPlan struct {
	direct   bool // the instruction itself is long enough
	windowed bool // a window of neighbouring instructions fits: win[a..b]
	a, b     int
	pinned   bool // no window, but a 7-byte one through a pinned slot (ADR 0026)
}

func (f *fsSite) plan(minLen int) (p fsPlan) {
	if f.x.n >= minLen {
		p.direct = true
		return
	}
	free := func(int, int) bool { return true }
	if p.a, p.b, p.windowed = planFSWindow(f.win, f.tgt, f.s, minLen, free); !p.windowed {
		_, _, _, p.pinned = planFSPinned(f.win, f.tgt, f.s, nil, free)
	}
	return
}

// ScanFS counts the %fs instructions of code by class (see FSClassCount): Near
// when the veneer is within rel32 reach of the code, Far otherwise.
func ScanFS(code []byte) FSReport { return ScanFSTLS(code, 0, nil) }

// ScanFSTLS is ScanFS for a file with TLS slots (elfdata.TLSSlots): slots are in a
// frame where code[0] is at position base.
func ScanFSTLS(code []byte, base uint64, slots []uint64) FSReport {
	var rep FSReport
	isSlot := func(off int64) bool {
		_, ok := slices.BinarySearch(slots, base+uint64(off))
		return ok
	}
	for _, f := range fsSites(code) {
		rep.Total++
		if b := code[f.x.off : f.x.off+f.x.n]; fsFaultsWithoutBase(b) {
			rep.Native++
		} else if p := f.win[max(f.s-1, 0)]; f.s > 0 && !f.tgt[f.s] && p.off+p.n == f.x.off && fsRelaxedFaults(code[p.off:f.x.off], b) {
			rep.Relaxed++
		} else if len(slots) > 0 && fsGotFaults(f.win, f.tgt, f.s, b, isSlot) {
			rep.GOT++
		} else if r, ok := parseFS(b); ok && r.index < 0 && r.disp == 0 && f.s > 0 {
			if p := f.win[f.s-1]; p.cls == clsRip && p.rkind == ripLoad64 && int(p.rdst) == r.base && p.off+p.n == f.x.off {
				rep.IE++
			}
		}
		if f.bad {
			rep.Unsupp++
			continue
		}
		for j, minLen := range []int{5, 7} {
			cc := &rep.Near
			if j == 1 {
				cc = &rep.Far
			}
			switch p := f.plan(minLen); {
			case p.direct:
				cc.Direct++
			case p.pinned:
				cc.Pin++
			case !p.windowed:
				cc.None++
			default:
				cc.Window++
				if j == 1 {
					for k := p.a; k <= p.b; k++ {
						if f.win[k].cls == clsRip {
							rep.Rip++
							break
						}
					}
				}
			}
		}
	}
	return rep
}

// FSWindow is a window of several instructions that a patch replaces by one jump
// (the instructions after the first are only reachable through the veneer).
type FSWindow struct {
	Lo, Hi int   // the bytes the window covers
	Insn   []int // offsets of the instructions in it, the first is Lo
	Rip    []int // offsets (in the code) of the disp32 of the rip-relative loads in it
}

// FSWindows returns the windows the patcher would plan for the %fs instructions of
// code that are shorter than minLen (the others are patched in place), and the
// offsets of all decoded instructions.
func FSWindows(code []byte, minLen int) (wins []FSWindow, starts []int) {
	for _, f := range fsSites(code) {
		if f.bad {
			continue
		}
		p := f.plan(minLen)
		if !p.windowed {
			continue
		}
		win := f.win
		w := FSWindow{Lo: win[p.a].off, Hi: win[p.b].off + win[p.b].n}
		for k := p.a; k <= p.b; k++ {
			w.Insn = append(w.Insn, win[k].off)
			if win[k].cls == clsRip {
				w.Rip = append(w.Rip, win[k].off+win[k].n-4)
			}
		}
		wins = append(wins, w)
	}
	for _, x := range decodeRange(code, 0, len(code), 0, nil, nil) {
		starts = append(starts, x.off)
	}
	return
}

// Decoded returns the offsets of the instructions the sweep over code finds, and of
// those of them that are %fs instructions (the decoder's view, for audits against
// another disassembler).
func Decoded(code []byte) (starts, fs []int) {
	for _, x := range decodeRange(code, 0, len(code), 0, nil, nil) {
		starts = append(starts, x.off)
		if x.cls == clsFS || x.cls == clsFSBad {
			fs = append(fs, x.off)
		}
	}
	return
}

// FSUnpatchable describes the %fs instructions of code for which no window of
// minLen bytes exists, nor a 7-byte one through a pinned slot (they run through the debugger), one line each: the site's
// offset and, for each instruction around it, offset, length, mnemonic, class and
// flags (T branch target, F cannot fault, R re-executable, P precise, B rolls back
// to the instruction before the site as window start).
func FSUnpatchable(code []byte, minLen int) (offs []int, desc []string) {
	return fsUnpatchable(code, minLen, nil)
}

// FSUnpatchableNative is FSUnpatchable for native mode (ADR 0058): only the sites it
// rewrites, so those without a window run in the debugger. slots and base as for
// ScanFSTLS.
func FSUnpatchableNative(code []byte, base uint64, slots []uint64, minLen int) (offs []int, desc []string) {
	isSlot := func(off int64) bool {
		_, ok := slices.BinarySearch(slots, base+uint64(off))
		return ok
	}
	return fsUnpatchable(code, minLen, func(f *fsSite) bool {
		b := code[f.x.off : f.x.off+f.x.n]
		p := f.win[max(f.s-1, 0)]
		return fsFaultsWithoutBase(b) ||
			f.s > 0 && !f.tgt[f.s] && p.off+p.n == f.x.off && fsRelaxedFaults(code[p.off:f.x.off], b) ||
			len(slots) > 0 && fsGotFaults(f.win, f.tgt, f.s, b, isSlot)
	})
}

func fsUnpatchable(code []byte, minLen int, keep func(*fsSite) bool) (offs []int, desc []string) {
	for _, f := range fsSites(code) {
		if f.bad || keep != nil && keep(&f) {
			continue
		}
		if p := f.plan(minLen); p.direct || p.windowed || p.pinned {
			continue
		}
		win, tgt, x := f.win, f.tgt, f.x
		var sb strings.Builder
		for k := range win {
			w := win[k]
			mark := " "
			if k == f.s {
				mark = "*"
			}
			fl := ""
			if tgt[k] {
				fl += "T"
			}
			if w.noFault {
				fl += "F"
			}
			if w.reexec {
				fl += "R"
			}
			if w.precise {
				fl += "P"
			}
			if k > f.s && rollsBack(win, f.s, k) {
				fl += "B"
			}
			sb.WriteString(fmt.Sprintf(" |%s%+d/%d %v c%d %s", mark, w.off-x.off, w.n, w.op, w.cls, fl))
		}
		offs = append(offs, x.off)
		desc = append(desc, sb.String())
	}
	return
}

// FSPaddingNear lists, for each %fs site of code (mapped at base) whose page offset
// is in pageOffs, the runs of nop padding a 2-byte jmp from it can reach: start,
// length, whether the instruction before is a jmp or ret (dead padding) and whether
// a direct branch of code targets an instruction inside the run past its start.
// A linear decode of all of code: an estimate for picking patch shapes.
func FSPaddingNear(code []byte, base uint64, pageOffs []uint64, fdeStart func(off int) bool) []string {
	var list []ins
	tgt := map[int]bool{}
	for off := 0; off < len(code); {
		x, next, ok := step(code, off)
		if ok {
			list = append(list, x)
			if x.hasTgt {
				tgt[x.tgt] = true
			}
		}
		off = next
	}
	isNop := func(x ins) bool {
		b := code[x.off:]
		return x.op == x86asm.NOP && !(len(b) >= 4 && b[0] == 0xF3 && b[1] == 0x0F && b[2] == 0x1E) // (not endbr)
	}
	var out []string
	for i, x := range list {
		if x.cls != clsFS && x.cls != clsFSBad || !slices.Contains(pageOffs, (base+uint64(x.off))&0xfff) {
			continue
		}
		s := fmt.Sprintf("site %#x (page offset %#x) % x:", base+uint64(x.off), (base+uint64(x.off))&0xfff, code[x.off:x.off+x.n])
		for j := max(0, i-200); j < min(len(list), i+200); j++ {
			if !isNop(list[j]) || j > 0 && isNop(list[j-1]) && list[j-1].off+list[j-1].n == list[j].off {
				continue // (not the start of a run)
			}
			k, n, inner := j, 0, false
			for ; k < len(list) && isNop(list[k]) && list[k].off == list[j].off+n; k++ {
				if k > j && tgt[list[k].off] {
					inner = true
				}
				n += list[k].n
			}
			d := list[j].off - (x.off + 2)
			if d < -300 || d > 300 {
				continue
			}
			fde := ""
			for a := list[j].off; a < list[j].off+n; a++ {
				if fdeStart != nil && fdeStart(a) {
					fde = fmt.Sprintf(" fde-start@%+d", a-list[j].off)
				}
			}
			dead := j > 0 && (list[j-1].op == x86asm.JMP || list[j-1].op == x86asm.RET) && list[j-1].off+list[j-1].n == list[j].off
			s += fmt.Sprintf(" [%+d len %d dead %v target-at-start %v target-inside %v%s]", d, n, dead, tgt[list[j].off], inner, fde)
		}
		out = append(out, s)
	}
	return out
}

// FastCoverage estimates how much of code a conservative length decoder (ADR 0068)
// would take without x86asm: of the instructions the sweep decodes, those with
// only REX and at most one 66 prefix, in the one-byte map or the 0f map outside
// 0f 38/0f 3a, no VEX/EVEX/XOP, not %fs-prefixed and not `0f 05`. It counts
// instructions and bytes, and how many fall back for each reason.
func FastCoverage(code []byte) (n, fast, bytes, fastBytes int, why map[string]int) {
	why = map[string]int{}
	for off := 0; off < len(code); {
		x, next, ok := step(code, off)
		off = next
		if !ok {
			why["no decode"]++
			continue
		}
		n++
		bytes += x.n
		b := code[x.off : x.off+x.n]
		r := fastReason(b)
		if r == "" {
			fast++
			fastBytes += x.n
		} else {
			why[r]++
		}
	}
	return
}

func fastReason(b []byte) string {
	i, n66 := 0, 0
	for ; i < len(b); i++ {
		switch c := b[i]; {
		case c == 0x66:
			n66++
		case c == 0x64:
			return "%fs prefix"
		case c == 0x65, c == 0x2e, c == 0x3e, c == 0x26, c == 0x36:
			return "segment prefix"
		case c == 0x67:
			return "address-size prefix"
		case c == 0xf0:
			return "lock"
		case c == 0xf2, c == 0xf3:
			return "f2/f3 prefix"
		default:
			goto rex
		}
	}
rex:
	if n66 > 1 {
		return "66 66"
	}
	if i < len(b) && b[i]&0xf0 == 0x40 {
		i++
	}
	if i >= len(b) {
		return "truncated"
	}
	switch c := b[i]; {
	case c == 0xc4 || c == 0xc5 || c == 0x62 || c == 0x8f:
		return "vex/evex/xop"
	case c == 0x0f:
		if i+1 >= len(b) {
			return "truncated"
		}
		switch b[i+1] {
		case 0x38, 0x3a:
			return "0f 38/0f 3a"
		case 0x05:
			return "syscall"
		}
		if n66 > 0 {
			return "66 0f (sse)"
		}
	}
	return ""
}
