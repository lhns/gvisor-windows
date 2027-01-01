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
	"encoding/binary"
	"encoding/hex"
	"runtime"
	"slices"
	"testing"

	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/x86asm"
)

func decodeAt(t *testing.T, b []byte) (x86asm.Inst, []byte) {
	t.Helper()
	in, err := x86asm.Decode(b, 64)
	if err != nil {
		t.Fatalf("decode % x: %v", b, err)
	}
	return in, b[in.Len:]
}

// TestFSVeneerEncoding decodes the veneers of a set of %fs instructions and
// checks that they are the same instructions on [scratch + ...], wrapped in the
// save, load and restore of the scratch register.
func TestFSVeneerEncoding(t *testing.T) {
	cases := [][]byte{
		{0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0},             // mov %fs:0x28,%rax
		{0x64, 0x48, 0x8b, 0x04, 0x25, 0xf8, 0xff, 0xff, 0xff},    // mov %fs:-8,%rax
		{0x64, 0x48, 0x8b, 0x01},                                  // mov %fs:(%rcx),%rax
		{0x64, 0x48, 0x8b, 0x41, 0xf8},                            // mov %fs:-8(%rcx),%rax
		{0x64, 0x4c, 0x8b, 0x34, 0x25, 0xf8, 0xff, 0xff, 0xff},    // mov %fs:-8,%r14 (Go)
		{0x64, 0x8b, 0x07},                                        // mov %fs:(%rdi),%eax
		{0x64, 0x48, 0x8b, 0x44, 0x7e, 0x10},                      // mov %fs:0x10(%rsi,%rdi,2),%rax
		{0x64, 0x4a, 0x8b, 0x44, 0xe3, 0x08},                      // mov %fs:8(%rbx,%r12,8),%rax
		{0x64, 0x48, 0x83, 0x04, 0x25, 0x40, 0, 0, 0, 5},          // addq $5,%fs:0x40
		{0x64, 0xc7, 0x04, 0x25, 0x48, 0, 0, 0, 0x34, 0x12, 0, 0}, // movl $0x1234,%fs:0x48
		{0x64, 0x8a, 0x3c, 0x25, 0x28, 0, 0, 0},                   // mov %fs:0x28,%bh
		{0x64, 0x40, 0x8a, 0x3c, 0x25, 0x28, 0, 0, 0},             // mov %fs:0x28,%dil
		{0x64, 0x4c, 0x8b, 0x04, 0x25, 0x10, 0, 0, 0},             // mov %fs:0x10,%r8
		{0x64, 0x4d, 0x8b, 0x4c, 0x24, 0x08},                      // mov %fs:8(%r12),%r9
		{0x64, 0x48, 0x8b, 0x04, 0x24},                            // mov %fs:(%rsp),%rax
		{0x64, 0x48, 0x8b, 0x45, 0x00},                            // mov %fs:0(%rbp),%rax
		{0x66, 0x64, 0x8b, 0x07},                                  // mov %fs:(%rdi),%ax
		{0xf0, 0x64, 0x48, 0x0f, 0xb1, 0x0c, 0x25, 0x40, 0, 0, 0}, // lock cmpxchg %rcx,%fs:0x40
		{0x64, 0x0f, 0x10, 0x04, 0x25, 0x40, 0, 0, 0},             // movups %fs:0x40,%xmm0
		{0x64, 0x0f, 0xb6, 0x04, 0x25, 0x28, 0, 0, 0},             // movzbl %fs:0x28,%eax
	}
	for _, orig := range cases {
		in, _ := decodeAt(t, orig)
		l := decodeRange(orig, 0, len(orig), 0, nil, nil)
		if len(l) != 1 {
			t.Errorf("% x: %d instructions", orig, len(l))
			continue
		}
		x := l[0]
		if x.cls != clsFS {
			t.Errorf("% x (%v): class %d, want clsFS", orig, in.Op, x.cls)
			continue
		}
		list := []ins{x}
		list[0].off, list[0].n = 0, len(orig)
		v, ok := buildFSVeneer(orig, 0x400000, list, 0, 0, 0)
		if !ok {
			t.Errorf("% x: no veneer", orig)
			continue
		}
		rest := v.code
		var insts []x86asm.Inst
		for len(rest) > 0 {
			if rest[0] == 0xFF && rest[1] == 0x25 { // jmp *0(%rip) and its literal
				break
			}
			var i x86asm.Inst
			i, rest = decodeAt(t, rest)
			insts = append(insts, i)
		}
		if len(insts) != 4 && len(insts) != 5 {
			t.Errorf("% x: %d instructions in the veneer: % x", orig, len(insts), v.code)
			continue
		}
		save, load, restore := insts[0], insts[1], insts[len(insts)-1]
		op := insts[len(insts)-2]
		r1, _ := save.Args[1].(x86asm.Reg)
		if m, ok := save.Args[0].(x86asm.Mem); save.Op != x86asm.MOV || !ok || m.Segment != x86asm.GS || m.Base != 0 || m.Index != 0 || m.Disp != 0x1488 {
			t.Errorf("% x: bad save %v", orig, save)
		}
		if m, ok := load.Args[1].(x86asm.Mem); load.Op != x86asm.MOV || load.Args[0] != save.Args[1] || !ok || m.Segment != x86asm.GS || m.Disp != 0x1490 {
			t.Errorf("% x: bad load %v", orig, load)
		}
		if m, ok := restore.Args[1].(x86asm.Mem); restore.Op != x86asm.MOV || restore.Args[0] != save.Args[1] || !ok || m.Segment != x86asm.GS || m.Disp != 0x1488 {
			t.Errorf("% x: bad restore %v", orig, restore)
		}
		if r1 < x86asm.RAX || r1 > x86asm.R15 {
			t.Errorf("% x: scratch %v is not a 64-bit register", orig, r1)
		}
		// The scratch register is not one the instruction uses.
		for _, a := range in.Args {
			switch a := a.(type) {
			case x86asm.Reg:
				if a == r1 || a+(x86asm.RAX-x86asm.EAX) == r1 {
					t.Errorf("% x: scratch %v is an operand", orig, r1)
				}
			case x86asm.Mem:
				if a.Base == r1 || a.Index == r1 {
					t.Errorf("% x: scratch %v is in the address", orig, r1)
				}
			}
		}
		// The operation: same mnemonic and operands, the memory operand relative
		// to the scratch register.
		if op.Op != in.Op {
			t.Errorf("% x: op %v, want %v", orig, op.Op, in.Op)
		}
		for i, a := range in.Args {
			m, isMem := a.(x86asm.Mem)
			if !isMem {
				if op.Args[i] != a {
					t.Errorf("% x: operand %d is %v, want %v", orig, i, op.Args[i], a)
				}
				continue
			}
			nm, ok := op.Args[i].(x86asm.Mem)
			if !ok || nm.Segment != 0 || int32(nm.Disp) != int32(m.Disp) || nm.Index != m.Index || (m.Index != 0 && nm.Scale != m.Scale) {
				t.Errorf("% x: operand %d is %v, want %v on %v", orig, i, op.Args[i], m, r1)
				continue
			}
			if m.Base == 0 {
				if nm.Base != r1 || len(insts) != 4 {
					t.Errorf("% x: base %v, want %v and no lea", orig, nm.Base, r1)
				}
			} else {
				lea := insts[2]
				lm, ok := lea.Args[1].(x86asm.Mem)
				if len(insts) != 5 || lea.Op != x86asm.LEA || lea.Args[0] != save.Args[1] || !ok || lm.Disp != 0 || nm.Base != r1 ||
					!(lm.Base == r1 && lm.Index == m.Base || lm.Base == m.Base && lm.Index == r1) {
					t.Errorf("% x: bad address computation %v / %v", orig, lea, op)
				}
			}
		}
	}
}

// TestScanFS checks the classification of %fs instructions by window.
func TestScanFS(t *testing.T) {
	code := []byte{
		0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0, // 9 bytes: direct
		0xb9, 8, 0, 0, 0, 0x64, 0x48, 0x8b, 0x01, // mov $8,%ecx; 4 bytes with a neighbour: window
		0x90, 0xeb, 0x00, 0x64, 0x8b, 0x01, 0xeb, 0x00, // 3 bytes between jumps
		0x48, 0x8b, 0x0d, 0x10, 0, 0, 0, 0x64, 0x8b, 0x01, // mov x(%rip),%rcx; mov %fs:(%rcx),%eax: window with a rip load
		0x64, 0x48, 0xa5, // movs: unsupported
		0x64, 0xc4, 0xe2, 0xfb, 0xf7, 0x04, 0x25, 0x98, 0x06, 0, 0, // a BMI2 op the decoder does not know
	}
	rep := ScanFS(code)
	if rep.Total != 6 || rep.Unsupp != 1 {
		t.Fatalf("report %+v: want 6 instructions, 1 unsupported", rep)
	}
	// the lone 3-byte one between jumps: near, the jump after it ends a window
	// (relocated as an absolute jump); far, 5 bytes are too short. The 4-byte
	// one after mov $8,%ecx has a window only with the near jump: under the far
	// jump's 7 bytes a fault of it would be reported at the window start, and the
	// mov writes its base (rollsBack); it starts at offset 5, so a pinned slot
	// reaches it (ADR 0026).
	wantNear := FSClassCount{Direct: 2, Window: 3}
	wantFar := FSClassCount{Direct: 2, Window: 1, Pin: 1, None: 1}
	if rep.Near != wantNear || rep.Far != wantFar {
		t.Errorf("near %+v, far %+v, want %+v, %+v", rep.Near, rep.Far, wantNear, wantFar)
	}
	if rep.Rip != 1 {
		t.Errorf("windows with a rip-relative load: %d, want 1", rep.Rip)
	}
}

// TestFSFaultsWithoutBase checks which %fs accesses native mode leaves alone.
func TestFSFaultsWithoutBase(t *testing.T) {
	for _, c := range []struct {
		name string
		b    []byte
		want bool
	}{
		{"fs:0x28", []byte{0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0}, true},
		{"fs:-0x58", []byte{0x64, 0x48, 0x8b, 0x04, 0x25, 0xa8, 0xff, 0xff, 0xff}, true},
		{"fs:0x3000000", []byte{0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0x03}, false},
		{"fs:(%rdx)", []byte{0x64, 0x48, 0x8b, 0x02}, false},
		{"rip-relative", []byte{0x64, 0x48, 0x8b, 0x05, 0, 0, 0, 0}, false},
		{"fs:0x10000", []byte{0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0x01, 0}, false},
		{"fs:8(%rsp)", []byte{0x64, 0x48, 0x8b, 0x44, 0x24, 0x08}, false},
	} {
		if got := fsFaultsWithoutBase(c.b); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// TestFSVEXPayload: a VEX or EVEX payload byte of 0x64 is not an %fs prefix (the
// decoder keeps the payload among the prefixes). The first cases are libjvm's
// AVX instructions that were taken for %fs sites the patcher could not rewrite
// (node platform-fs-unrewritten-sites-silent); the last are real %fs ones.
func TestFSVEXPayload(t *testing.T) {
	for _, c := range []struct {
		b    []byte
		isFS bool
	}{
		{[]byte{0xc5, 0x64, 0x54, 0x05, 0x6d, 0x19, 0x08, 0x00}, false},             // vandps rip-relative
		{[]byte{0xc5, 0x64, 0x55, 0x15, 0x00, 0x96, 0x07, 0x00}, false},             // vandnps rip-relative
		{[]byte{0xc5, 0x64, 0x56, 0x54, 0x24, 0x40}, false},                         // vorps 0x40(%rsp)
		{[]byte{0xc5, 0x64, 0x59, 0x3d, 0x72, 0x93, 0x07, 0x00}, false},             // vmulps rip-relative
		{[]byte{0x62, 0xf1, 0x64, 0x49, 0x56, 0x1d, 0x97, 0x9d, 0x07, 0x00}, false}, // EVEX vorps rip-relative
		{[]byte{0x62, 0xf1, 0x64, 0x4b, 0x56, 0x1d, 0xec, 0x9b, 0x07, 0x00}, false}, // EVEX vorps rip-relative
		{[]byte{0x64, 0xc5, 0xf8, 0x10, 0x04, 0x25, 0x40, 0, 0, 0}, true},           // vmovups %fs:0x40,%xmm0
		{[]byte{0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0}, true},                 // mov %fs:0x28,%rax
	} {
		b := append(append([]byte(nil), c.b...), make([]byte, 15)...)
		x, _, ok := step(b, 0)
		if !ok || x.n != len(c.b) {
			t.Errorf("% x: step gives ok %v length %d, want %d", c.b, ok, x.n, len(c.b))
			continue
		}
		if fs := x.cls == clsFS || x.cls == clsFSBad; fs != c.isFS {
			t.Errorf("% x: class %d, an %%fs site: %v, want %v", c.b, x.cls, fs, c.isFS)
		}
	}
}

// TestFSVeneerVEX checks the veneers of VEX-encoded %fs instructions byte for
// byte (the decoder does not know them all).
func TestFSVeneerVEX(t *testing.T) {
	cases := []struct{ orig, want []byte }{
		{ // BMI2 op on %fs:0x698 (glibc)
			[]byte{0x64, 0xc4, 0xe2, 0xfb, 0xf7, 0x04, 0x25, 0x98, 0x06, 0, 0},
			[]byte{0xc4, 0xe2, 0xfb, 0xf7, 0x84, 0x23, 0x98, 0x06, 0, 0},
		},
		{ // vmovups %fs:0x40,%xmm0
			[]byte{0x64, 0xc5, 0xf8, 0x10, 0x04, 0x25, 0x40, 0, 0, 0},
			[]byte{0xc5, 0xf8, 0x10, 0x84, 0x23, 0x40, 0, 0, 0},
		},
		{ // BMI2 op on %fs:-8(%rcx)
			[]byte{0x64, 0xc4, 0xe2, 0xf9, 0xf7, 0x41, 0xf8},
			[]byte{0x48, 0x8d, 0x5c, 0x0b, 0x00, 0xc4, 0xe2, 0xf9, 0xf7, 0x84, 0x23, 0xf8, 0xff, 0xff, 0xff},
		},
	}
	for _, c := range cases {
		l := decodeRange(c.orig, 0, len(c.orig), 0, nil, nil)
		if len(l) != 1 || l[0].n != len(c.orig) || l[0].cls != clsFS {
			t.Errorf("% x: decoded as %+v", c.orig, l)
			continue
		}
		v, ok := buildFSVeneer(c.orig, 0x400000, l, 0, 0, 0)
		if !ok || !bytes.Contains(v.code, c.want) {
			t.Errorf("% x: veneer % x does not contain % x", c.orig, v.code, c.want)
		}
	}
}

func TestSplitFSAt(t *testing.T) {
	body := []byte{0x48, 0x89, 0xe5, 0x0f, 0xb6, 0x05, 0xbd, 0x40, 0x0c, 0x00} // mov %rsp,%rbp; movzbl rip-relative
	for _, tail := range [][]byte{{0x64}, {0x64, 0x88}, {0x64, 0x88, 0x04}, {0x64, 0x48, 0x8b, 0x04, 0x25, 1}, {0x66, 0x64, 0x89}, {0x65, 0x88}} {
		code := append(append(make([]byte, 0, 40), body...), tail...)
		if p := splitFSAt(code, scanText(code, 0, true, nil).end15); p != len(body) {
			t.Errorf("tail % x: split at %d, want %d", tail, p, len(body))
		}
	}
	for _, tail := range [][]byte{{0x48}, {0x48, 0x89}, {0x0f}, nil} {
		code := append(append(make([]byte, 0, 40), body...), tail...)
		if p := splitFSAt(code, scanText(code, 0, true, nil).end15); p != -1 {
			t.Errorf("tail % x: split at %d, want none", tail, p)
		}
	}
	whole := append(append([]byte(nil), body...), 0x64, 0x88, 0x04, 0x25, 0x11, 0x06, 0, 0)
	if p := splitFSAt(whole, scanText(whole, 0, true, nil).end15); p != -1 {
		t.Errorf("a whole instruction is reported split at %d", p)
	}
	wholeGS := append(append([]byte(nil), body...), 0x65, 0x88, 0x04, 0x25, 0x11, 0x06, 0, 0)
	if p := splitFSAt(wholeGS, scanText(wholeGS, 0, true, nil).end15); p != -1 {
		t.Errorf("a whole %%gs instruction is reported split at %d", p)
	}
}

// TestDecodeBoundaries: instructions that the decoder once got the length of, which
// made the sweep swallow the first bytes of the next instruction (an %fs instruction
// after a vzeroupper was never rewritten).
func TestDecodeBoundaries(t *testing.T) {
	fsLoad := []byte{0x64, 0x48, 0x2b, 0x04, 0x25, 0x28, 0, 0, 0} // sub %fs:0x28,%rax
	for _, c := range []struct {
		name string
		code []byte
		n    int // length of the first instruction
	}{
		{"vzeroupper", []byte{0xc5, 0xf8, 0x77}, 3},
		{"vzeroall", []byte{0xc5, 0xfc, 0x77}, 3},
		{"vzeroupper, 3-byte VEX", []byte{0xc4, 0xe1, 0x78, 0x77}, 4},
		{"endbr64", []byte{0xf3, 0x0f, 0x1e, 0xfa}, 4},
		{"endbr32", []byte{0xf3, 0x0f, 0x1e, 0xfb}, 4},
		{"vmovdqu", []byte{0xc5, 0xfe, 0x6f, 0x07}, 4},
		{"andn", []byte{0xc4, 0xe2, 0x78, 0xf2, 0xc1}, 5},
		{"shrx with a memory operand", []byte{0xc4, 0xe2, 0x7b, 0xf7, 0x44, 0x24, 0x08}, 7},
		{"rorx", []byte{0xc4, 0xe3, 0x7b, 0xf0, 0xc1, 0x05}, 6},
		{"kmovd", []byte{0xc5, 0xfb, 0x93, 0xc0}, 4},
		{"rdsspq", []byte{0xf3, 0x48, 0x0f, 0x1e, 0xc8}, 5},
		{"saveprevssp", []byte{0xf3, 0x0f, 0x01, 0xea}, 4},
		{"incsspq", []byte{0xf3, 0x48, 0x0f, 0xae, 0xeb}, 5},
		{"rstorssp", []byte{0xf3, 0x0f, 0x01, 0x69, 0xf8}, 5},
		{"EVEX vmovups", []byte{0x62, 0xf1, 0x7c, 0x48, 0x10, 0x00}, 6},
	} {
		for _, next := range [][]byte{{0x48, 0x8b, 0x45, 0xc8}, {0x48, 0x8b}, {0x45, 0xc8}} {
			code := append(append(append([]byte(nil), c.code...), next...), fsLoad...)
			// next is not always whole instructions: only the first instruction's length is checked
			list := decodeRange(code, 0, len(code), 0, nil, nil)
			if len(list) == 0 || list[0].n != c.n {
				t.Errorf("%s: length of the first instruction in % x is %v, want %d", c.name, code, list, c.n)
			}
		}
		// followed by whole instructions, the %fs one is found
		code := append(append(append([]byte(nil), c.code...), 0x48, 0x8b, 0x45, 0xc8), fsLoad...)
		list := decodeRange(code, 0, len(code), 0, nil, nil)
		found := false
		for _, x := range list {
			if x.off == len(code)-len(fsLoad) && (x.cls == clsFS) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: the %%fs instruction after it is not found in % x: %v", c.name, code, list)
		}
	}
}

// TestInsnLen: the one length function agrees with the sweep's step on plain, CET,
// unknown (BMI, mask, EVEX) and %fs-prefixed VEX instructions, followed by code or
// by the zero padding splitFSAt and fsSplitRun give it.
func TestInsnLen(t *testing.T) {
	for _, c := range [][]byte{
		{0x48, 0x89, 0xe5},
		{0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0},
		{0x64, 0xc4, 0xe2, 0xfb, 0xf7, 0x04, 0x25, 0x98, 0x06, 0, 0}, // shrx %fs
		{0x64, 0xc5, 0xf8, 0x10, 0x04, 0x25, 0x40, 0, 0, 0},          // vmovups %fs
		{0x64, 0xc4, 0xe2, 0xf9, 0xf7, 0x41, 0xf8},
		{0xf3, 0x0f, 0x1e, 0xfa},             // endbr64
		{0xf3, 0x48, 0x0f, 0x1e, 0xc8},       // rdsspq
		{0xf3, 0x0f, 0x01, 0x69, 0xf8},       // rstorssp
		{0xc4, 0xe2, 0x78, 0xf2, 0xc1},       // andn
		{0xc4, 0xe3, 0x7b, 0xf0, 0xc1, 0x05}, // rorx
		{0xc5, 0xfb, 0x93, 0xc0},             // kmovd
		{0x62, 0xf1, 0x7c, 0x48, 0x10, 0x00}, // EVEX vmovups
		{0xc5, 0xf8, 0x77},                   // vzeroupper
	} {
		for _, tail := range [][]byte{make([]byte, 15), {0x48, 0x8b, 0x45, 0xc8, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90}} {
			b := append(append([]byte(nil), c...), tail...)
			x, _, ok := step(b, 0)
			want := 0
			if ok {
				want = x.n
			}
			if want != len(c) {
				t.Errorf("step gives %d for % x, want %d", want, c, len(c))
			}
			if n := insnLen(b); n != want {
				t.Errorf("insnLen of % x is %d, step gives %d", b, n, want)
			}
		}
	}
	if n := insnLen([]byte{0x06}); n != 0 { // invalid in 64-bit mode
		t.Errorf("insnLen of an invalid byte is %d", n)
	}
}

// TestScanGSResync: after bytes that do not decode, or in an instruction with a
// prefix the CPU refuses, a linear decode is out of step; an instruction it reads
// there is dropped when a 0x65 inside it starts a rewritable %gs instruction
// (resyncGS). So is one that runs over the first 16-aligned boundary after a jump
// or return onto a %gs instruction that starts there (entryAt). In step, a real
// instruction's bytes win. Serially and in chunks.
func TestScanGSResync(t *testing.T) {
	defer func(c, h, p int) { scanMinChunk, scanHead = c, h; runtime.GOMAXPROCS(p) }(scanMinChunk, scanHead, runtime.GOMAXPROCS(0))
	// boot.oat's trampolines: jmp *%gs:disp32, int3, 7 x 0xff (the last 0xff and the
	// next entry's 65 ff decode as jmp *-1(%rbp)), one per 8-aligned disp32 below 0x2000.
	table := []byte{0xc3}
	var want []int
	for d := 0; d < 0x2000; d += 8 {
		want = append(want, len(table))
		table = append(table, 0x65, 0xff, 0x24, 0x25)
		table = binary.LittleEndian.AppendUint32(table, uint32(d))
		table = append(table, 0xcc, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	}
	// libart: mov %gs:0xd8,%rax behind 67 f0 (lock mov: #UD, no real instruction),
	// after a jump over them and after a byte that does not decode.
	lockMov := []byte{0x67, 0xf0, 0x65, 0x48, 0x8b, 0x04, 0x25, 0xd8, 0, 0, 0}
	// in step: movabs $imm64,%rax whose immediate holds a %gs instruction's bytes
	movabs := []byte{0x48, 0xb8, 0x65, 0x48, 0x8b, 0x04, 0x25, 0xd8, 0, 0}
	// boot.oat's InetAddressHolder.init: the previous method's jmp, 9 bytes of zero
	// padding and the OatQuickMethodHeader (03 9f 0f 00) before the 16-aligned entry
	// at 32; `0f 00 89 56 0c 65 48` (str) runs over it (entryAt).
	oat := slices.Concat(bytes.Repeat([]byte{0x90}, 14), []byte{0xe9, 0x45, 0xff, 0xff, 0xff}, make([]byte, 9),
		[]byte{0x03, 0x9f, 0x0f, 0x00, 0x89, 0x56, 0x0c, 0x65, 0x48, 0x8b, 0x04, 0x25, 0x90, 0, 0, 0, 0xc3})
	// the same bytes with no transfer before them: in step, the str is taken
	noJmp := slices.Clone(oat)
	copy(noJmp[14:], []byte{0xb8, 0x45, 0xff, 0xff, 0xff}) // mov $..,%eax
	cases := []struct {
		name string
		code []byte
		want []int // the %gs sites
	}{
		{"oat method entry", oat, []int{35}},
		{"oat bytes without a transfer", noJmp, nil},
		{"trampoline table", table, want},
		{"lock mov after a jump", slices.Concat([]byte{0x90, 0xeb, 0x02}, lockMov, []byte{0xc3}), []int{5}},
		{"lock mov after a bad byte", slices.Concat([]byte{0x90, 0x06}, lockMov, []byte{0xc3}), []int{4}},
		{"gs bytes in an immediate", slices.Concat([]byte{0x90}, movabs, []byte{0xc3}), nil},
	}
	for _, c := range cases {
		for _, cfg := range []struct {
			name            string
			procs, chunk, h int
		}{{"serial", 1, scanMinChunk, scanHead}, {"chunks", 8, 4 << 10, 64}, {"short heads", 8, 4 << 10, 3}} {
			runtime.GOMAXPROCS(cfg.procs)
			scanMinChunk, scanHead = cfg.chunk, cfg.h
			var got []int
			for _, s := range scanText(c.code, 0, true, nil).sites {
				if s.fs {
					got = append(got, s.off)
				}
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("%s, %s: %%gs sites %v, want %v", c.name, cfg.name, got, c.want)
			}
		}
		var dec []int
		for _, x := range decodeRange(c.code, 0, len(c.code), 0, nil, nil) {
			if x.cls == clsFS {
				dec = append(dec, x.off)
			}
		}
		if !slices.Equal(dec, c.want) {
			t.Errorf("%s: decodeRange finds %%gs instructions at %v, want %v", c.name, dec, c.want)
		}
	}
}

// TestFSVeneerBranch: a jmp or jcc that ends a window becomes an absolute jump
// to its target in the veneer (a jcc over the window's end jump to a stub).
func TestFSVeneerBranch(t *testing.T) {
	const base = 0x7f00_0000_0000
	for _, tc := range []struct {
		name string
		br   []byte
		jcc  bool
	}{{"jne rel8", []byte{0x75, 0x10}, true}, {"je rel32", []byte{0x0f, 0x84, 0x00, 0x01, 0, 0}, true}, {"jmp rel32", []byte{0xe9, 0x00, 0x02, 0, 0}, false}} {
		code := append([]byte{0x64, 0x48, 0x8b, 0x01}, tc.br...) // mov %fs:(%rcx),%rax; branch
		l := decodeRange(code, 0, len(code), 0, nil, nil)
		if len(l) != 2 || l[1].cls != clsBranch {
			t.Fatalf("%s: %d instructions, branch class %d", tc.name, len(l), l[len(l)-1].cls)
		}
		siteEffects(code, l)
		a, b, ok := planFSWindow(l, []bool{false, false}, 0, 5, func(int, int) bool { return true })
		if !ok || a != 0 || b != 1 {
			t.Fatalf("%s: window %d..%d %v, want the branch in it", tc.name, a, b, ok)
		}
		v, ok := buildFSVeneer(code, base, l, 0, 1, 0)
		if !ok {
			t.Fatalf("%s: no veneer", tc.name)
		}
		target := binary.LittleEndian.AppendUint64(nil, base+uint64(l[1].tgt))
		end := binary.LittleEndian.AppendUint64(nil, base+uint64(len(code)))
		if tc.jcc {
			cc := tc.br[0] // (the rel8 form's opcode, or the second byte of 0f 8x)
			if cc == 0x0f {
				cc = tc.br[1]
			}
			want := []byte{0x70 | cc&0xF, 14, 0xff, 0x25, 0, 0, 0, 0}
			want = append(append(want, end...), 0xff, 0x25, 0, 0, 0, 0)
			want = append(want, target...)
			if !bytes.HasSuffix(v.code, want) || v.takenV != uint32(len(v.code)-14) || v.takenO != int64(l[1].tgt) {
				t.Errorf("%s: veneer % x (taken %d, %d), want it to end in % x", tc.name, v.code, v.takenV, v.takenO, want)
			}
		} else {
			want := append(append([]byte{0xff, 0x25, 0, 0, 0, 0}, target...), 0xff, 0x25, 0, 0, 0, 0)
			if !bytes.HasSuffix(v.code, append(want, end...)) || v.takenV != 0 {
				t.Errorf("%s: veneer % x, want it to end in % x", tc.name, v.code, append(want, end...))
			}
		}
	}
}

// TestPlanPinnedAvail: a site whose shortest pinned window needs a kind of slot
// that is used up takes a longer window of a kind that is left (ADR 0026).
func TestPlanPinnedAvail(t *testing.T) {
	// P (1 byte, can run again) ; mov %fs:(%rdx),%rax (4) ; mov (%rax),%rsi (3, faults, reads rax)
	list := []ins{
		{off: 0, n: 1, cls: clsOK, reexec: true, precise: true, wr: 1 << 3},
		{off: 1, n: 4, cls: clsFS, reexec: true, precise: true, rd: 1 << 2, wr: 1 << 0},
		{off: 5, n: 3, cls: clsOK, precise: true, rd: 1 << 0, wr: 1 << 6},
	}
	tgt := make([]bool, 3)
	free := func(int, int) bool { return true }
	for _, tc := range []struct {
		name    string
		left    uint8 // kinds left (bits: pinAt4 alone 1, pinAt5 alone 2)
		a, b    int
		pins    uint8
		planned bool
	}{
		{"all left", 3, 1, 2, pinAt4, true},
		{"offset 4 used up", 2, 0, 2, pinAt5, true},
		{"none left", 0, 0, 0, 0, false},
	} {
		avail := func(p uint8) bool {
			switch p {
			case pinAt4:
				return tc.left&1 != 0
			case pinAt5:
				return tc.left&2 != 0
			}
			return false
		}
		a, b, pins, ok := planFSPinned(list, tgt, 1, avail, free)
		if ok != tc.planned || ok && (a != tc.a || b != tc.b || pins != tc.pins) {
			t.Errorf("%s: window %d..%d pins %d planned %v, want %d..%d pins %d %v", tc.name, a, b, pins, ok, tc.a, tc.b, tc.pins, tc.planned)
		}
	}
}

// TestFSBranchVeneer checks the veneer of near calls and jumps through %fs
// memory: the target is loaded into the scratch register, which is swapped back
// with the save slot; a call pushes the guest's return address (a relocated
// literal), and the window ends at the branch.
func TestFSBranchVeneer(t *testing.T) {
	const base = 0x400000
	for _, c := range []struct {
		orig []byte
		call bool
	}{
		{[]byte{0x64, 0xff, 0x14, 0x25, 0x18, 0xca, 0xff, 0xff}, true},  // call *%fs:0xffffffffffffca18 (opencode)
		{[]byte{0x64, 0xff, 0x24, 0x25, 0x58, 0xca, 0xff, 0xff}, false}, // jmp *%fs:0xffffffffffffca58
		{[]byte{0x64, 0xff, 0x14, 0xcd, 0x08, 0, 0, 0}, true},           // call *%fs:8(,%rcx,8)
		{[]byte{0x64, 0x41, 0xff, 0x54, 0x24, 0x10}, true},              // call *%fs:0x10(%r12)
	} {
		l := decodeRange(c.orig, 0, len(c.orig), 0, nil, nil)
		if len(l) != 1 || l[0].cls != clsFS {
			t.Errorf("% x: not one rewritable %%fs instruction: %+v", c.orig, l)
			continue
		}
		v, ok := buildFSVeneer(c.orig, base, l, 0, 0, 0)
		if !ok {
			t.Errorf("% x: no veneer", c.orig)
			continue
		}
		var ops []x86asm.Op
		for off := 0; off < int(v.jmpAt)+1; {
			in, err := x86asm.Decode(v.code[off:], 64)
			if err != nil {
				t.Fatalf("% x: veneer % x does not decode at %d: %v", c.orig, v.code, off, err)
			}
			ops = append(ops, in.Op)
			if uint32(off) == v.jmpAt {
				if m, ok := in.Args[0].(x86asm.Mem); in.Op != x86asm.JMP || !ok || m.Segment != x86asm.GS || m.Disp != int64(stubasm.TebSave) {
					t.Errorf("% x: final instruction %v, want jmp *%%gs:save", c.orig, in)
				}
			}
			if uint32(off) == v.restore && in.Op != x86asm.XCHG {
				t.Errorf("% x: %v at the restore offset, want xchg", c.orig, in)
			}
			off += in.Len
		}
		n := len(ops)
		if ops[n-1] != x86asm.JMP || (c.call && ops[n-2] != x86asm.PUSH) || (!c.call && ops[n-2] != x86asm.XCHG) {
			t.Errorf("% x: veneer ops %v", c.orig, ops)
		}
		if c.call {
			if len(v.abs) != 1 || int(v.abs[0])+8 != len(v.code) || binary.LittleEndian.Uint64(v.code[v.abs[0]:]) != base+uint64(len(c.orig)) {
				t.Errorf("% x: return address literal %v in % x", c.orig, v.abs, v.code)
			}
		} else if len(v.abs) != 0 || int(v.jmpAt)+8 != len(v.code) {
			t.Errorf("% x: jmp veneer % x has a literal", c.orig, v.code)
		}
	}
	// A window never continues past the branch: the call returns to the bytes after it.
	code := []byte{0xb8, 0x10, 0, 0, 0, 0x64, 0xff, 0x10, 0x90, 0x90, 0x90, 0x90, 0x90} // mov $16,%eax; call *%fs:(%rax); nops
	l := decodeRange(code, 0, len(code), 0, nil, nil)
	tgt := make([]bool, len(l))
	a, b, ok := planFSWindow(l, tgt, 1, 7, func(int, int) bool { return true })
	if ok && b != 1 {
		t.Errorf("window %d..%d continues past the call", a, b)
	}
	if a, b, ok = planFSWindow(l, tgt, 1, 5, func(int, int) bool { return true }); !ok || a != 0 || b != 1 {
		t.Errorf("5-byte window %d..%d %v, want 0..1", a, b, ok)
	}
}

func TestFSRelaxedFaults(t *testing.T) {
	for _, c := range []struct {
		prev, b []byte
		want    bool
	}{
		{[]byte{0x48, 0xc7, 0xc0, 0xa8, 0xff, 0xff, 0xff}, []byte{0x64, 0x48, 0x8b, 0x00}, true},        // mov $-0x58,%rax; mov %fs:(%rax),%rax
		{[]byte{0x49, 0xc7, 0xc0, 0xa8, 0xff, 0xff, 0xff}, []byte{0x64, 0x49, 0x8b, 0x00}, true},        // %r8
		{[]byte{0x48, 0xc7, 0xc0, 0x00, 0x00, 0x00, 0x03}, []byte{0x64, 0x48, 0x8b, 0x00}, false},       // 0x3000000: mapped maybe
		{[]byte{0x48, 0xc7, 0xc1, 0xa8, 0xff, 0xff, 0xff}, []byte{0x64, 0x48, 0x8b, 0x00}, false},       // another register
		{[]byte{0x48, 0xc7, 0xc0, 0xa8, 0xff, 0xff, 0xff}, []byte{0x64, 0x48, 0x8b, 0x04, 0x08}, false}, // an index register
	} {
		if got := fsRelaxedFaults(c.prev, c.b); got != c.want {
			t.Errorf("fsRelaxedFaults(% x, % x) = %v, want %v", c.prev, c.b, got, c.want)
		}
	}
}

// TestFSGotFaults: `mov x(%rip),%reg; mov %fs:disp(%reg),...` is kept native only when
// the slot is a TPOFF64 slot and the access is reg + disp, disp small.
func TestFSGotFaults(t *testing.T) {
	ld := []byte{0x48, 0x8b, 0x05, 0x10, 0, 0, 0}  // mov 0x10(%rip),%rax: slot at 7+0x10
	ld8 := []byte{0x4c, 0x8b, 0x05, 0x10, 0, 0, 0} // mov 0x10(%rip),%r8
	ld32 := []byte{0x8b, 0x05, 0x10, 0, 0, 0}      // mov 0x10(%rip),%eax
	lea := []byte{0x48, 0x8d, 0x05, 0x10, 0, 0, 0} // lea 0x10(%rip),%rax
	const slot = 7 + 0x10
	for _, c := range []struct {
		name  string
		prev  []byte
		fs    []byte
		slots []int64
		tgt   bool
		want  bool
	}{
		{"mov %fs:(%rax),%rax", ld, []byte{0x64, 0x48, 0x8b, 0x00}, []int64{slot}, false, true},
		{"%r8", ld8, []byte{0x64, 0x49, 0x8b, 0x00}, []int64{slot}, false, true},
		{"disp8", ld, []byte{0x64, 0x48, 0x8b, 0x40, 0x08}, []int64{slot}, false, true},
		{"disp32 negative", ld, []byte{0x64, 0x48, 0x8b, 0x80, 0xf0, 0xff, 0xff, 0xff}, []int64{slot}, false, true},
		{"disp32 large", ld, []byte{0x64, 0x48, 0x8b, 0x80, 0, 0, 1, 0}, []int64{slot}, false, false},
		{"not a slot", ld, []byte{0x64, 0x48, 0x8b, 0x00}, []int64{slot + 8}, false, false},
		{"no slots", ld, []byte{0x64, 0x48, 0x8b, 0x00}, nil, false, false},
		{"branch target", ld, []byte{0x64, 0x48, 0x8b, 0x00}, []int64{slot}, true, false},
		{"another register", ld, []byte{0x64, 0x48, 0x8b, 0x01}, []int64{slot}, false, false},
		{"index register", ld, []byte{0x64, 0x48, 0x8b, 0x04, 0x08}, []int64{slot}, false, false},
		{"32-bit load", ld32, []byte{0x64, 0x48, 0x8b, 0x00}, []int64{slot - 1}, false, false},
		{"lea", lea, []byte{0x64, 0x48, 0x8b, 0x00}, []int64{slot}, false, false},
	} {
		code := append(slices.Clone(c.prev), c.fs...)
		l := decodeRange(code, 0, len(code), 0, nil, nil)
		if len(l) < 2 {
			t.Errorf("%s: decoded %d instructions", c.name, len(l))
			continue
		}
		tgt := make([]bool, len(l))
		tgt[1] = c.tgt
		isSlot := func(off int64) bool { return slices.Contains(c.slots, off) }
		if got := fsGotFaults(l, tgt, 1, c.fs, isSlot); got != c.want {
			t.Errorf("%s: fsGotFaults = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestFSPlanPadding: the hot site of glibc's parser loop (an engine's libc, page
// offset 0x4c0): the instruction after the %fs load is a branch target, so no window
// fits, but the 10-byte padding before it, after a jmp, takes the jump.
func TestFSPlanPadding(t *testing.T) {
	code, err := hex.DecodeString("84c07510eb2d662e0f1f84000000000064498b30480fbec8f6444e012075043c3a75100fb6420148" + "83c201c642ff0084")
	if err != nil {
		t.Fatal(err)
	}
	free := func(lo, hi int) bool { return true }
	for _, f := range fsSites(code) {
		if f.x.off != 0x10 {
			continue
		}
		if _, _, ok := planFSWindow(f.win, f.tgt, f.s, 7, free); ok {
			t.Fatalf("a window of 7 bytes: want none (the next instruction is a branch target)")
		}
		a, b, ok := planFSPadding(f.win, f.tgt, f.s, 7, free)
		if !ok || f.win[a].off != 6 || f.win[b].off != 0x10 {
			t.Fatalf("padding window %v [%d,%d]: want the nop at 6 and the site at 0x10", ok, a, b)
		}
		// A shorter padding than the jump, or no unconditional jmp before it: none.
		if _, _, ok := planFSPadding(f.win, f.tgt, f.s, 11, free); ok {
			t.Errorf("an 11-byte jump in 10 bytes of padding")
		}
		short := append([]byte(nil), code...)
		short[4] = 0x74 // je instead of jmp: the padding can be fallen into
		for _, g := range fsSites(short) {
			if g.x.off == 0x10 {
				if _, _, ok := planFSPadding(g.win, g.tgt, g.s, 7, free); ok {
					t.Errorf("padding after a conditional branch")
				}
			}
		}
		return
	}
	t.Fatal("no fs site at 0x10")
}

// TestFSPlanNearPad: a scan reports the runs of nop padding, and planFSNearPad takes
// the nearest one a 2-byte jmp reaches, skipping runs that are too short, too far,
// taken or a branch target inside.
func TestFSPlanNearPad(t *testing.T) {
	code := []byte{0x31, 0xdb} // xor %ebx,%ebx
	pad := len(code)
	code = append(code, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0) // 10-byte nop
	code = append(code, 0xb3, 0x07, 0xeb, 0xfe)                      // mov $7,%bl; jmp .
	site := len(code)
	code = append(code, 0x64, 0x48, 0x8b, 0x02, 0x48, 0x89, 0xc7, 0xc3) // mov %fs:(%rdx),%rax; mov %rax,%rdi; ret
	r := scanText(code, 0, true, nil)
	if len(r.pads) != 1 || r.pads[0].off != pad || r.pads[0].n != 10 || r.pads[0].inner {
		t.Fatalf("pads %+v: want one of 10 bytes at %d", r.pads, pad)
	}
	x := ins{off: site, n: 4}
	free := func(lo, hi int) bool { return true }
	if at, end, ok := planFSNearPad(r.pads, x, 7, free); !ok || at != pad+2 || end != pad+10 {
		t.Fatalf("planFSNearPad: %d %d %v, want the jump at %d, the run's end %d", at, end, ok, pad+2, pad+10)
	}
	if _, _, ok := planFSNearPad(r.pads, x, 9, free); ok {
		t.Errorf("a 9-byte jump after the 2-byte jmp in 10 bytes")
	}
	if _, _, ok := planFSNearPad([]padRun{{off: pad, n: 10, inner: true}}, x, 7, free); ok {
		t.Errorf("a run with a branch target inside")
	}
	if _, _, ok := planFSNearPad([]padRun{{off: site + 200, n: 10}}, x, 7, free); ok {
		t.Errorf("a run out of reach")
	}
	if _, _, ok := planFSNearPad(r.pads, x, 7, func(lo, hi int) bool { return false }); ok {
		t.Errorf("a taken run")
	}
}

// TestFSPlanRelay: planFSRelay takes a short run in reach of the site as a hop to a
// long run in reach of the hop, and refuses what planFSNearPad refuses.
func TestFSPlanRelay(t *testing.T) {
	x := ins{off: 400, n: 4}
	free := func(lo, hi int) bool { return true }
	pads := []padRun{{off: 400 - 142, n: 10}, {off: 400 - 26, n: 6}}
	if _, _, ok := planFSNearPad(pads, x, 7, free); ok {
		t.Fatalf("a run in direct reach (the test's layout is wrong)")
	}
	hop, end1, at, end, ok := planFSRelay(pads, x, 7, free)
	if !ok || hop != 400-24 || end1 != 400-20 || at != 400-140 || end != 400-132 {
		t.Fatalf("planFSRelay: %d %d %d %d %v, want the hop at %d, its run's end %d, the jump at %d, the end %d", hop, end1, at, end, ok, 400-24, 400-20, 400-140, 400-132)
	}
	if _, _, _, _, ok := planFSRelay([]padRun{{off: 400 - 142, n: 10, inner: true}, {off: 400 - 26, n: 6}}, x, 7, free); ok {
		t.Errorf("a long run with a branch target inside")
	}
	if _, _, _, _, ok := planFSRelay([]padRun{{off: 400 - 142, n: 10}, {off: 400 - 26, n: 3}}, x, 7, free); ok {
		t.Errorf("a hop in a 3-byte run")
	}
	if _, _, _, _, ok := planFSRelay([]padRun{{off: 400 - 300, n: 10}, {off: 400 - 26, n: 6}}, x, 7, free); ok {
		t.Errorf("a long run out of the hop's reach")
	}
}
