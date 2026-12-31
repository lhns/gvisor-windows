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
	"testing"

	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/x86asm"
)

// %gs sites (ADR 0086): the planner treats the 0x65 prefix like 0x64.

var gsForms = [][]byte{
	{0x65, 0x48, 0x8b, 0x04, 0x25, 0xd8, 0, 0, 0},          // mov %gs:0xd8,%rax
	{0x65, 0x48, 0x89, 0x04, 0x25, 0xa8, 0, 0, 0},          // mov %rax,%gs:0xa8
	{0x65, 0x83, 0x3c, 0x25, 0x24, 0, 0, 0, 0},             // cmpl $0,%gs:0x24
	{0x65, 0x48, 0x8b, 0x08},                               // mov %gs:(%rax),%rcx
	{0x65, 0xff, 0x14, 0x25, 0xe8, 0x04, 0, 0},             // call *%gs:0x4e8
	{0x65, 0xff, 0x24, 0x25, 0xe8, 0x04, 0, 0},             // jmp *%gs:0x4e8
	{0x65, 0xff, 0x94, 0x24, 0x10, 0, 0, 0},                // call *%gs:0x10(%rsp)
	{0x65, 0x48, 0x8b, 0x04, 0x25, 0xf8, 0xff, 0xff, 0xff}, // mov %gs:-8,%rax
}

func TestGSParse(t *testing.T) {
	for _, b := range gsForms {
		r, ok := parseFS(b)
		if !ok || !r.gs {
			t.Errorf("% x: parse ok=%v gs=%v", b, ok, r.gs)
		}
		if fsFaultsWithoutBase(b) {
			t.Errorf("% x: a %%gs access never faults without a base (the TEB is mapped)", b)
		}
		if !hasGSPrefix(b) || !hasFSPrefix(b) || hasFSOnlyPrefix(b) {
			t.Errorf("% x: prefix predicates", b)
		}
	}
	// Both overrides: not rewritable.
	if _, ok := parseFS([]byte{0x64, 0x65, 0x8b, 0x00}); ok {
		t.Error("fs and gs together parsed")
	}
}

func TestGSClassifyAndScan(t *testing.T) {
	for _, b := range gsForms {
		l := decodeRange(b, 0, len(b), nil, nil)
		if len(l) != 1 || l[0].cls != clsFS {
			t.Errorf("% x: %v, want one clsFS", b, l)
		}
	}
	// Native mode's scan drops %fs accesses a zero base faults on, never a %gs one.
	code := []byte{
		0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0, // mov %fs:0x28,%rax (dropped)
		0x65, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0, // mov %gs:0x28,%rax (kept)
		0xc3,
	}
	r := scanTextWant(code, 0, fsUnproven, nil)
	if len(r.sites) != 1 || r.sites[0].off != 9 {
		t.Fatalf("sites %+v, want only the %%gs one at 9", r.sites)
	}
	if r2 := scanTextWant(code, 0, fsAll, nil); len(r2.sites) != 2 {
		t.Errorf("rewrite mode: %d sites, want 2", len(r2.sites))
	}
	// The pre-filter must not skip a text with only a %gs prefix byte.
	if r3 := scanTextWant([]byte{0x65, 0x48, 0x8b, 0x08, 0xc3}, 0, fsUnproven, nil); len(r3.sites) != 1 {
		t.Errorf("0x65-only text: %d sites, want 1", len(r3.sites))
	}
}

func TestGSVeneerEncoding(t *testing.T) {
	for _, orig := range gsForms {
		l := decodeRange(orig, 0, len(orig), nil, nil)
		if len(l) != 1 {
			t.Fatalf("% x: %d instructions", orig, len(l))
		}
		list := []ins{l[0]}
		v, ok := buildFSVeneer(orig, 0x400000, list, 0, 0, 0)
		if !ok {
			t.Errorf("% x: no veneer", orig)
			continue
		}
		// The base comes from TebGS, never TebFS, and the guest's access has no
		// segment left.
		load := gsMov(true, v.r1, stubasm.TebGS)
		if !bytes.Contains(v.code, load) || bytes.Contains(v.code, gsMov(true, v.r1, stubasm.TebFS)) {
			t.Errorf("% x: veneer does not load the base from TebGS: % x", orig, v.code)
		}
		if r, _ := parseFS(orig); r.branch() != 0 {
			continue // (a call or jmp veneer ends in the guest's return address literal)
		}
		rest := v.code
		for len(rest) > 0 && !(rest[0] == 0xFF && rest[1] == 0x25) {
			var in x86asm.Inst
			in, rest = decodeAt(t, rest)
			for _, a := range in.Args {
				if m, ok := a.(x86asm.Mem); ok && m.Segment == x86asm.GS && (m.Disp != int64(stubasm.TebSave) && m.Disp != int64(stubasm.TebGS)) {
					t.Errorf("% x: guest access kept its %%gs: %v", orig, in)
				}
			}
		}
	}
}

func TestGSInPlace(t *testing.T) {
	for _, c := range []struct {
		b    []byte
		off  int32
		ok   bool
		call bool
	}{
		{[]byte{0x65, 0xff, 0x14, 0x25, 0xe8, 0x04, 0, 0}, 0x4e8, true, true},
		{[]byte{0x65, 0xff, 0x24, 0x25, 0xe8, 0x04, 0, 0}, 0x4e8, true, false},
		{[]byte{0x65, 0xff, 0x14, 0x25, 0xe9, 0x04, 0, 0}, 0, false, true},     // unaligned
		{[]byte{0x65, 0xff, 0x14, 0x25, 0, 0, 0, 0x80}, 0, false, true},        // negative
		{[]byte{0x65, 0xff, 0x14, 0x25, 0, 0, 0x10, 0}, 0, false, true},        // beyond gsTrampMax
		{[]byte{0x65, 0xff, 0x54, 0x24, 0x10}, 0, false, true},                 // not disp32 absolute
		{[]byte{0x65, 0x48, 0x8b, 0x04, 0x25, 0xd8, 0, 0, 0}, 0, false, false}, // a load
	} {
		off, ok := gsInPlace(c.b)
		if ok != c.ok || ok && off != c.off {
			t.Errorf("% x: %d %v, want %d %v", c.b, off, ok, c.off, c.ok)
			continue
		}
		if !ok {
			continue
		}
		slot := uint32(0x40001000)
		nb := gsInPlaceBytes(c.b, slot)
		if len(nb) != len(c.b) || nb[0] != 0x90 {
			t.Errorf("% x: in place % x", c.b, nb)
			continue
		}
		in, _ := decodeAt(t, nb[1:])
		want := x86asm.JMP
		if c.call {
			want = x86asm.CALL
		}
		if m, isMem := in.Args[0].(x86asm.Mem); in.Op != want || !isMem || m.Segment != 0 || m.Base != 0 || m.Disp != int64(slot) || in.Len != 7 {
			t.Errorf("% x: rewritten as %v", c.b, in)
		}
	}
}

func TestGSTrampoline(t *testing.T) {
	c := gsTramp(0x4e8)
	if len(c) != gsTrampLen {
		t.Fatalf("length %d, want %d", len(c), gsTrampLen)
	}
	rest := c
	var offs []int
	var ins5 []x86asm.Inst
	for len(rest) > 0 {
		offs = append(offs, len(c)-len(rest))
		var in x86asm.Inst
		in, rest = decodeAt(t, rest)
		ins5 = append(ins5, in)
	}
	if len(ins5) != 5 || offs[1] != gsTrampLoad || offs[4] != gsTrampJmp {
		t.Fatalf("instructions at %v: %v", offs, ins5)
	}
	seg := func(a x86asm.Arg, disp int64) bool {
		m, ok := a.(x86asm.Mem)
		return ok && m.Segment == x86asm.GS && m.Base == 0 && m.Disp == disp
	}
	if i := ins5[0]; i.Op != x86asm.MOV || !seg(i.Args[0], int64(stubasm.TebSave)) || i.Args[1] != x86asm.RBX {
		t.Errorf("save: %v", i)
	}
	if i := ins5[1]; i.Op != x86asm.MOV || !seg(i.Args[1], int64(stubasm.TebGS)) || i.Args[0] != x86asm.RBX {
		t.Errorf("load base: %v", i)
	}
	if i := ins5[2]; i.Op != x86asm.MOV || i.Args[0] != x86asm.RBX {
		t.Errorf("load target: %v", i)
	} else if m, ok := i.Args[1].(x86asm.Mem); !ok || m.Base != x86asm.RBX || m.Disp != 0x4e8 || m.Segment != 0 {
		t.Errorf("load target operand: %v", i.Args[1])
	}
	if i := ins5[3]; i.Op != x86asm.XCHG {
		t.Errorf("xchg: %v", i)
	}
	if i := ins5[4]; i.Op != x86asm.JMP || !seg(i.Args[0], int64(stubasm.TebSave)) {
		t.Errorf("jmp: %v", i)
	}
}

// A %gs access between a ret and a branch target has no window of any length: it
// takes the debugger (ud2), never "left as it is".
func TestGSNoWindow(t *testing.T) {
	code := []byte{
		0xc3,                   // ret
		0x65, 0x48, 0x8b, 0x08, // mov %gs:(%rax),%rcx
		0x48, 0x89, 0xc8, // mov %rcx,%rax (a branch target)
		0xc3,
	}
	list := decodeRange(code, 0, len(code), nil, nil)
	if len(list) != 4 || list[1].cls != clsFS {
		t.Fatalf("list %+v", list)
	}
	tgt := []bool{false, false, true, false}
	free := func(lo, hi int) bool { return true }
	for _, minLen := range []int{5, 7} {
		if _, _, ok := planFSWindow(list, tgt, 1, minLen, free); ok {
			t.Errorf("window of %d bytes found", minLen)
		}
	}
	if _, _, ok := planFSPadding(list, tgt, 1, 5, free); ok {
		t.Error("padding window found")
	}
}

func TestCountGSInsns(t *testing.T) {
	var b []byte
	b = append(b, make([]byte, 64)...)
	b = append(b, 0x65, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0)
	b = append(b, 0x90, 0x90)
	b = append(b, 0x65, 0xff, 0x14, 0x25, 0xe8, 0x04, 0, 0)
	b = append(b, 0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0) // %fs: not counted
	if n := countGSInsns(b); n != 2 {
		t.Errorf("count %d, want 2", n)
	}
	if n := countGSInsns(make([]byte, 1<<16)); n != 0 {
		t.Errorf("zeros: %d", n)
	}
}

// siteAt returns the scan site at off, or nil.
func siteAt(r *scanResult, off int) *scanSite {
	for i := range r.sites {
		if r.sites[i].off == off {
			return &r.sites[i]
		}
	}
	return nil
}

// TestGSDeadRuns: the sweep marks a %gs site that follows an unconditional jump
// with nothing reaching it in between (ADR 0086 amendment, clause 4): claude's two
// shapes; not when a direct branch lands between, after nop padding, or with no
// jump before it.
func TestGSDeadRuns(t *testing.T) {
	for _, tc := range []struct {
		name string
		code []byte
		site int
		dead bool
	}{
		// lea 0(%rip),%rsi; xor %eax,%eax; jmp *(%rsi,%rax,8); [65 00 00] 00; add %r13,%r8; ret
		{"claude jump table", []byte{0x48, 0x8d, 0x35, 0, 0, 0, 0, 0x31, 0xc0, 0xff, 0x24, 0xc6, 0x65, 0x00, 0x00, 0x00, 0x4d, 0x01, 0xe8, 0xc3}, 12, true},
		// jmp +4; [65 01 00] 00; movzwl %r10w,%r10d; ret
		{"claude jmp rel8", []byte{0xeb, 0x04, 0x65, 0x01, 0x00, 0x00, 0x45, 0x0f, 0xb7, 0xd2, 0xc3}, 2, true},
		// je +2 (to the site); ret; [65 00 00] ...: a direct branch reaches it
		{"direct branch target", []byte{0x74, 0x01, 0xc3, 0x65, 0x00, 0x00, 0x00, 0x4d, 0x01, 0xe8, 0xc3}, 3, false},
		// ret; nop padding; [65 48 8b 08]
		{"after padding", []byte{0xc3, 0x0f, 0x1f, 0x00, 0x65, 0x48, 0x8b, 0x08, 0xc3}, 4, false},
		// mov %rax,%rbx; [65 48 8b 08]
		{"no jump", []byte{0x48, 0x89, 0xc3, 0x65, 0x48, 0x8b, 0x08, 0xc3}, 3, false},
		// ret; [65 48 8b 04 25 d8 00 00 00]: dead, but an absolute form
		{"absolute after ret", []byte{0xc3, 0x65, 0x48, 0x8b, 0x04, 0x25, 0xd8, 0, 0, 0, 0xc3}, 1, true},
	} {
		r := scanTextWant(tc.code, 0, fsAll, nil)
		s := siteAt(r, tc.site)
		if s == nil {
			t.Errorf("%s: no site at %d: %+v", tc.name, tc.site, r.sites)
			continue
		}
		if got := s.dead >= 0; got != tc.dead {
			t.Errorf("%s: dead %d, want dead %v", tc.name, s.dead, tc.dead)
		}
	}
	// A stop between the jump and the site (an FDE start after a gap) reaches it.
	code := []byte{0xeb, 0x04, 0x65, 0x01, 0x00, 0x00, 0x45, 0x0f, 0xb7, 0xd2, 0xc3}
	if s := siteAt(scanTextWant(code, 0, fsAll, []int{2}), 2); s == nil || s.dead >= 0 {
		t.Errorf("stop at the site: %+v, want a site with dead -1", s)
	}
}

// TestGSBadEncoding: encodings no CPU runs or no compiler emits are data (clause 2),
// and gsAbsForm finds the absolute Thread-access forms (clause 4).
func TestGSBadEncoding(t *testing.T) {
	for _, tc := range []struct {
		b        []byte
		bad, abs bool
	}{
		{[]byte{0x67, 0xf0, 0x65, 0x48, 0x8b, 0x04, 0x24}, true, false}, // lock mov: #UD
		{[]byte{0x65, 0x2e, 0x63, 0x63, 0x00}, true, false},             // two segment overrides ("e.cc")
		{[]byte{0x65, 0x6e}, true, false},                               // outsb ("en")
		{[]byte{0xf0, 0x65, 0x48, 0x01, 0x03}, false, false},            // lock add %rax,%gs:(%rbx)
		{[]byte{0x65, 0x48, 0x8b, 0x08}, false, false},                  // mov %gs:(%rax),%rcx
		{[]byte{0x65, 0x00, 0x00}, false, false},                        // add %al,%gs:(%rax) (valid, register form)
		{[]byte{0x65, 0x48, 0x8b, 0x04, 0x25, 0xd8, 0, 0, 0}, false, true},
		{[]byte{0x65, 0xff, 0x14, 0x25, 0xe8, 0x04, 0, 0}, false, true},
		{[]byte{0x65, 0x48, 0xa1, 1, 2, 3, 4, 5, 6, 7, 8}, false, true}, // movabs moffs
	} {
		l := decodeRange(tc.b, 0, len(tc.b), nil, nil)
		if len(l) == 0 {
			t.Errorf("% x: does not decode", tc.b)
			continue
		}
		if got := gsBadEncoding(tc.b, l[0].op); got != tc.bad {
			t.Errorf("% x (%v): bad %v, want %v", tc.b, l[0].op, got, tc.bad)
		}
		if got := gsAbsForm(tc.b); got != tc.abs {
			t.Errorf("% x: abs %v, want %v", tc.b, got, tc.abs)
		}
	}
}
