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

// Package gsplan is a copy of the platform-independent part of winstub (scanner,
// decoder, window planner, veneer builder) with the segment prefix switched from
// %fs (0x64) to %gs (0x65), for sizing ADR 0086 option 1. Measurement only: the
// engine's code is not changed.
package gsplan

import (
	"fmt"
	"strings"
)

// Kinds of plan for one site.
const (
	KDirect = iota // the instruction itself is long enough for the jump
	KWindow        // a window of neighbouring instructions
	KPinned        // a 7-byte window through a pinned slot
	KNone          // no window
	NKinds
)

// Plan is what the patcher would do for one site with a jump of 5 (near) or 7 (far) bytes.
type Plan struct {
	Kind   int
	Veneer int   // bytes of the veneer (0: none built)
	Pins   uint8 // pinned slot kinds the window needs (pinAt4, pinAt5)
	NoVen  bool  // a window exists but the veneer builder refused it
}

// Site is one %gs instruction.
type Site struct {
	Off        int
	Len        int
	Bad        bool // an encoding the rewrite does not handle
	Near, Far  Plan
	Shape      string // the instruction's bytes up to the displacement, disp and immediates masked
	Neighbours string // the neighbours' mnemonics and classes (as fsscan -none)
	CallJmp    bool   // call *%gs:... or jmp *%gs:...
}

const veneerBase = 0x7f0000000000

func plan(f *fsSite, code []byte, minLen int) Plan {
	free := func(int, int) bool { return true }
	var p Plan
	var a, b int
	switch {
	case f.x.n >= minLen:
		p.Kind, a, b = KDirect, f.s, f.s
	default:
		var ok bool
		if a, b, ok = planFSWindow(f.win, f.tgt, f.s, minLen, free); ok {
			p.Kind = KWindow
		} else if a, b, p.Pins, ok = planFSPinned(f.win, f.tgt, f.s, nil, free); ok {
			p.Kind = KPinned
		} else {
			p.Kind = KNone
			return p
		}
	}
	v, ok := buildFSVeneer(code, veneerBase, f.win, a, b, f.s)
	if !ok {
		p.NoVen = true
		return p
	}
	p.Veneer = len(v.code)
	return p
}

// Analyze returns the %gs sites of code (decoded from offset 0).
func Analyze(code []byte) []Site {
	var out []Site
	for _, f := range fsSites(code) {
		f := f
		b := code[f.x.off : f.x.off+f.x.n]
		s := Site{Off: f.x.off, Len: f.x.n, Bad: f.bad}
		if r, ok := parseFS(b); ok {
			n := len(b) - len(r.tail) - r.dispLen
			s.Shape = fmt.Sprintf("% x", b[:n])
			if r.dispLen > 0 {
				s.Shape += fmt.Sprintf(" d%d", r.dispLen)
			}
			if len(r.tail) > 0 {
				s.Shape += fmt.Sprintf(" i%d", len(r.tail))
			}
			s.CallJmp = r.branch() != 0
		} else {
			s.Shape = fmt.Sprintf("unparsed % x", b[:min(len(b), 6)])
		}
		if f.bad {
			s.Near, s.Far = Plan{Kind: KNone}, Plan{Kind: KNone}
		} else {
			s.Near, s.Far = plan(&f, code, 5), plan(&f, code, 7)
		}
		var sb strings.Builder
		for k := range f.win {
			w := f.win[k]
			mark := ""
			if k == f.s {
				mark = "*"
			}
			fl := ""
			if f.tgt[k] {
				fl += "T"
			}
			if w.noFault {
				fl += "F"
			}
			sb.WriteString(fmt.Sprintf("%s%v/%d c%d%s; ", mark, w.op, w.n, w.cls, fl))
		}
		s.Neighbours = sb.String()
		out = append(out, s)
	}
	return out
}

// Pin kinds as bits of Plan.Pins.
const (
	PinAt4 = pinAt4
	PinAt5 = pinAt5
)
