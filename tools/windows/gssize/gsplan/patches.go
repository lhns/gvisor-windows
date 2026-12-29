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

package gsplan

// Patch is what the patcher does for one %gs site: the window [W0, W0+WLen) of
// the code is replaced by a jump to Veneer. The veneer is built for code at
// address 0, so every 8-byte value at an offset of Abs is a code offset the
// loader must relocate.
type Patch struct {
	Site    int
	W0      int
	WLen    int
	Kind    int // KDirect, KWindow, KPinned, KNone
	Pins    uint8
	Veneer  []byte
	Abs     []uint32
	Refused bool // a window exists but no veneer could be built
}

// Patches plans every %gs site of code for a jump of minLen bytes (5 near, 7 far).
func Patches(code []byte, minLen int) []Patch {
	var out []Patch
	free := func(int, int) bool { return true }
	for _, f := range fsSites(code) {
		f := f
		p := Patch{Site: f.x.off, Kind: KNone}
		if f.bad {
			out = append(out, p)
			continue
		}
		a, b := f.s, f.s
		switch {
		case f.x.n >= minLen:
			p.Kind = KDirect
		default:
			var ok bool
			if a, b, ok = planFSWindow(f.win, f.tgt, f.s, minLen, free); ok {
				p.Kind = KWindow
			} else if a, b, p.Pins, ok = planFSPinned(f.win, f.tgt, f.s, nil, free); ok {
				p.Kind = KPinned
			} else {
				out = append(out, p)
				continue
			}
		}
		v, ok := buildFSVeneer(code, 0, f.win, a, b, f.s)
		if !ok {
			p.Refused = true
			out = append(out, p)
			continue
		}
		p.W0 = f.win[a].off
		p.WLen = f.win[b].off + f.win[b].n - p.W0
		p.Veneer, p.Abs = v.code, v.abs
		out = append(out, p)
	}
	return out
}
