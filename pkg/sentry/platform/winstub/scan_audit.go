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
	"strings"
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
}

// ScanFS counts the %fs instructions of code by class (see FSClassCount): Near
// when the veneer is within rel32 reach of the code, Far otherwise.
func ScanFS(code []byte) FSReport {
	var rep FSReport
	scan := scanText(code, 0, true, nil)
	for i := range scan.sites {
		site := &scan.sites[i]
		if !site.fs {
			continue
		}
		rep.Total++
		x := site.win[site.s]
		if x.cls == clsFSBad {
			rep.Unsupp++
			continue
		}
		win, tgt := site.win[:site.n], site.tgt[:site.n]
		for j, minLen := range []int{5, 7} {
			cc := &rep.Near
			if j == 1 {
				cc = &rep.Far
			}
			if x.n >= minLen {
				cc.Direct++
				continue
			}
			a, b, ok := planFSWindow(win, tgt, site.s, minLen, func(int, int) bool { return true })
			if !ok {
				if _, _, _, pinned := planFSPinned(win, tgt, site.s, nil, func(int, int) bool { return true }); pinned {
					cc.Pin++
				} else {
					cc.None++
				}
				continue
			}
			cc.Window++
			if j == 1 {
				for k := a; k <= b; k++ {
					if win[k].cls == clsRip {
						rep.Rip++
						break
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
	scan := scanText(code, 0, true, nil)
	for i := range scan.sites {
		site := &scan.sites[i]
		if !site.fs {
			continue
		}
		x := site.win[site.s]
		if x.cls == clsFSBad || x.n >= minLen {
			continue
		}
		win, tgt := site.win[:site.n], site.tgt[:site.n]
		a, b, ok := planFSWindow(win, tgt, site.s, minLen, func(int, int) bool { return true })
		if !ok {
			continue
		}
		w := FSWindow{Lo: win[a].off, Hi: win[b].off + win[b].n}
		for k := a; k <= b; k++ {
			w.Insn = append(w.Insn, win[k].off)
			if win[k].cls == clsRip {
				w.Rip = append(w.Rip, win[k].off+win[k].n-4)
			}
		}
		wins = append(wins, w)
	}
	for _, x := range decodeRange(code, 0, len(code), nil, nil) {
		starts = append(starts, x.off)
	}
	return
}

// Decoded returns the offsets of the instructions the sweep over code finds, and of
// those of them that are %fs instructions (the decoder's view, for audits against
// another disassembler).
func Decoded(code []byte) (starts, fs []int) {
	for _, x := range decodeRange(code, 0, len(code), nil, nil) {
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
	scan := scanText(code, 0, true, nil)
	for i := range scan.sites {
		site := &scan.sites[i]
		if !site.fs {
			continue
		}
		x := site.win[site.s]
		if x.cls == clsFSBad || x.n >= minLen {
			continue
		}
		win, tgt := site.win[:site.n], site.tgt[:site.n]
		if _, _, ok := planFSWindow(win, tgt, site.s, minLen, func(int, int) bool { return true }); ok {
			continue
		}
		if _, _, _, ok := planFSPinned(win, tgt, site.s, nil, func(int, int) bool { return true }); ok {
			continue
		}
		var sb strings.Builder
		for k := range win {
			w := win[k]
			mark := " "
			if k == site.s {
				mark = "*"
			}
			f := ""
			if tgt[k] {
				f += "T"
			}
			if w.noFault {
				f += "F"
			}
			if w.reexec {
				f += "R"
			}
			if w.precise {
				f += "P"
			}
			if k > site.s && rollsBack(win, site.s, k) {
				f += "B"
			}
			sb.WriteString(fmt.Sprintf(" |%s%+d/%d %v c%d %s", mark, w.off-x.off, w.n, w.op, w.cls, f))
		}
		offs = append(offs, x.off)
		desc = append(desc, sb.String())
	}
	return
}
