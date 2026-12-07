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
	"os"
	"slices"
	"testing"
)

func reachedSet(w *walker) []int {
	var out []int
	for o := range w.code {
		if w.reached(o) {
			out = append(out, o)
		}
	}
	return out
}

func checkReached(t *testing.T, name string, code []byte, entries []int, want []int) {
	t.Helper()
	w := newWalker(code)
	for _, e := range entries {
		w.walk(e)
	}
	if got := reachedSet(w); !slices.Equal(got, want) {
		t.Errorf("%s: reached %#x, want %#x", name, got, want)
	}
}

// TestWalkSynthetic: the rules of the walker on hand-made code.
func TestWalkSynthetic(t *testing.T) {
	// A call whose callee never returns: the bytes after it are data (a string).
	checkReached(t, "call over a string", []byte{
		0xe8, 0x05, 0, 0, 0, // 0: call 10
		0x0f, 0x05, 'a', 'b', 'c', // 5: the string
		0xeb, 0xfe, // 10: jmp 10
	}, []int{0}, []int{0, 10})
	// A callee that returns: the code after the call runs.
	checkReached(t, "call that returns", []byte{
		0xe8, 0x04, 0, 0, 0, // 0: call 9
		0x0f, 0x05, 0x90, 0xc3, // 5: syscall; nop; ret
		0xc3, // 9: ret
	}, []int{0}, []int{0, 5, 7, 8, 9})
	// call +0; pop %rax: the callee is the next instruction.
	checkReached(t, "call then pop", []byte{
		0xe8, 0, 0, 0, 0, // 0: call 5
		0x58,       // 5: pop %rax
		0x0f, 0x05, // 6: syscall
		0xc3, // 8: ret
	}, []int{0}, []int{0, 5, 6, 8})
	// Both arms of a conditional branch, not the bytes between them.
	checkReached(t, "jcc", []byte{
		0x74, 0x03, // 0: je 5
		0x0f, 0x05, // 2: syscall
		0xc3,                // 4: ret
		0xb8, 0x27, 0, 0, 0, // 5: mov $39,%eax
		0xc3, // 10: ret
	}, []int{0}, []int{0, 2, 4, 5, 10})
	// A direct jmp ends the path.
	checkReached(t, "jmp", []byte{
		0xeb, 0x02, // 0: jmp 4
		0x0f, 0x05, // 2: data
		0xc3, // 4: ret
	}, []int{0}, []int{0, 4})
	// An indirect jmp, a ret, hlt, ud2, int3 and undecodable bytes end the path.
	for name, stop := range map[string][]byte{"jmp *%rax": {0xff, 0xe0}, "ret": {0xc3}, "hlt": {0xf4}, "ud2": {0x0f, 0x0b}, "int3": {0xcc}, "invalid": {0x06}} {
		checkReached(t, name, append(slices.Clone(stop), 0x0f, 0x05), []int{0}, []int{0})
	}
	// An indirect call falls through.
	checkReached(t, "indirect call", []byte{0xff, 0xd0, 0x0f, 0x05, 0xc3}, []int{0}, []int{0, 2, 4})
	// Recursion: a callee still being computed does not return.
	checkReached(t, "recursion", []byte{0xe8, 0xfb, 0xff, 0xff, 0xff, 0x0f, 0x05}, []int{0}, []int{0})
	// Never outside the text, and not through a truncated instruction at its end.
	checkReached(t, "out of range", []byte{0xe9, 0, 0x10, 0, 0, 0x0f, 0x05}, []int{0}, []int{0})
	checkReached(t, "truncated", []byte{0x90, 0x0f}, []int{0}, []int{0})
	checkReached(t, "entry outside", []byte{0xc3}, []int{5, -1}, nil)
}

// TestWalkIncremental: a later entry explores only what is new, and the pages with
// new instructions are reported once.
func TestWalkIncremental(t *testing.T) {
	code := make([]byte, 3*4096)
	code[0] = 0xc3
	copy(code[4096:], []byte{0x0f, 0x05, 0xeb, 0xfe})
	copy(code[8192:], []byte{0x90, 0xc3})
	w := newWalker(code)
	w.walk(0)
	if d := w.takeDirty(); !slices.Equal(d, []int{0}) {
		t.Fatalf("dirty after the first entry: %v", d)
	}
	w.walk(0)
	if d := w.takeDirty(); len(d) != 0 {
		t.Fatalf("dirty after the same entry: %v", d)
	}
	w.walk(4096)
	w.walk(8192)
	d := w.takeDirty()
	slices.Sort(d)
	if !slices.Equal(d, []int{1, 2}) {
		t.Fatalf("dirty after the other entries: %v", d)
	}
	if !w.covered(4097) || w.covered(4098+2) || !w.reached(4098) {
		t.Fatalf("covered/reached wrong")
	}
	want := []span{{0, 4}}
	if got := w.runs(4096, 8192); !slices.Equal(got, want) {
		t.Fatalf("runs %v, want %v", got, want)
	}
	if got := w.runs(4096, 4098); !slices.Equal(got, []span{{0, 2}}) {
		t.Fatalf("runs clipped %v", got)
	}
}

// TestWalkUPXStub walks UPX 4.2.4's stub page (hello_upx at 0x4f3000, a static
// program with no section headers and no unwind information: file text page 0x4f3000
// holds stage 1 and the compressed stage 2) from the program's entry, offset 0x2c0.
// The three syscalls of the normal path are reached. The pairs inside the compressed
// bytes (0x616) and the %fs look-alikes in them (0x458, 0x490, 0xa2f) are not. Nor
// are the two syscalls of the error path (0x433, 0x43b: "PROT_EXEC|PROT_WRITE
// failed" and exit(127)): no direct flow leads to them, only an indirect jump does;
// the execute breakpoints catch them.
func TestWalkUPXStub(t *testing.T) {
	page, err := os.ReadFile("testdata/upx424_stub_page.bin")
	if err != nil || len(page) != 4096 {
		t.Fatalf("stub page: %v (%d bytes)", err, len(page))
	}
	w := newWalker(page)
	w.walk(0x2c0)
	for _, o := range []int{0x4e2, 0x524, 0x553} {
		if !w.reached(o) {
			t.Errorf("syscall at %#x is not reached", o)
		}
	}
	for _, o := range []int{0x616, 0x458, 0x490, 0xa2f, 0x433, 0x43b} {
		if w.covered(o) {
			t.Errorf("%#x is reached or inside a reached instruction", o)
		}
	}
}
