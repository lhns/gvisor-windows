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
	"math/rand"
	"testing"

	pkgcontext "gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// mapLazyFile maps data as the lazily patched text of a file (platform.LazyTextMapper
// with file set), the route of a file with no section headers.
func (h *harness) mapLazyFile(mm *testMM, addr uint64, data []byte) {
	h.t.Helper()
	lm := mm.as.(platform.LazyTextMapper)
	if err := lm.MapFileLazy(hostarch.Addr(addr), &bytesFile{data: data}, memmap.FileRange{Start: 0, End: uint64(len(data))}, rx, false, true); err != nil {
		h.t.Fatalf("MapFileLazy: %v", err)
	}
}

func leaJmp(target int) []byte {
	// lea target(%rip),%rax; jmp *%rax: the flow of the code at target is hidden
	// from a walk.
	return append([]byte{0x48, 0x8d, 0x05}, append(le32(uint32(target-7)), 0xff, 0xe0)...)
}

// TestWalkLazyFile: in the lazy text of a file only the code that the flow of what
// ran reaches is patched; the bytes around it stay exactly as the file has them, and
// a syscall that is only reached through an indirect jump is caught by an execute
// breakpoint instead of the tripwire.
func TestWalkLazyFile(t *testing.T) {
	h := newHarness(t)
	mm := h.newMM()
	as := mm.as.(*addressSpace)
	const base = 0xB00000
	data := make([]byte, 3*pageSz)
	// Page 0: a syscall reached directly.
	copy(data, []byte{0xb8, 39, 0, 0, 0, 0x0f, 0x05, 0xc3})
	// Page 1: a syscall behind an indirect jump.
	p1 := data[pageSz:]
	copy(p1, leaJmp(0x40))
	copy(p1[0x40:], []byte{0xb8, 40, 0, 0, 0, 0x0f, 0x05, 0xc3})
	// Page 2: code at the start and the end, and in between compressed-looking bytes
	// with syscall and %fs look-alikes (a packer's stub page).
	p2 := data[2*pageSz:]
	rand.New(rand.NewSource(1)).Read(p2[0x20:0xf00])
	copy(p2, []byte{0xb8, 41, 0, 0, 0, 0x0f, 0x05, 0xe9})
	copy(p2[8:], le32(0xf00-12))
	copy(p2[0x100:], []byte{0x0f, 0x05})
	copy(p2[0x200:], []byte{0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0})
	copy(p2[0x300:], []byte{0x0f, 0x05})
	copy(p2[0x500:], []byte{0x0f, 0x05})
	copy(p2[0xf00:], []byte{0xb8, 42, 0, 0, 0, 0x0f, 0x05, 0xc3})
	h.mapLazyFile(mm, base, data)
	page := func(i int) []byte {
		t.Helper()
		b, ok := as.readStub(base+uint64(i)*pageSz, pageSz)
		if !ok {
			t.Fatalf("page %d is not readable", i)
		}
		return b
	}
	c := h.p.NewContext(pkgcontext.Background())
	defer c.Release()
	run := func(what string, page int, want uint64) {
		t.Helper()
		ac := newAC(base+uint64(page)*pageSz, 0)
		if nr := h.syscall(c, mm, ac); nr != want {
			t.Fatalf("%s: syscall %d, want %d", what, nr, want)
		}
	}
	run("directly reached syscall", 0, 39)
	if bytes.Equal(page(0), data[:pageSz]) {
		t.Errorf("page 0 was not patched")
	}
	run("syscall behind an indirect jump", 1, 40)
	// Page 2: the code is patched, the bytes between stay as they are.
	ac := newAC(base+2*pageSz, 0)
	if nr := h.syscall(c, mm, ac); nr != 41 {
		t.Fatalf("page 2: syscall %d, want 41", nr)
	}
	if nr := h.syscall(c, mm, ac); nr != 42 {
		t.Fatalf("page 2 after the jump: syscall %d, want 42", nr)
	}
	got := page(2)
	if bytes.Equal(got[:0x20], p2[:0x20]) {
		t.Errorf("page 2: the code at its start was not patched")
	}
	if !bytes.Equal(got[0x20:0xf00], p2[0x20:0xf00]) {
		t.Errorf("page 2: the bytes between the code were changed")
	}
}

// TestWalkLazyFSIndirect: an %fs instruction that only an indirect jump reaches is
// left as it is; in rewrite mode it faults and the debugger runs it (fsFault), natively
// it just runs. The syscall after it is only reached that way too.
func TestWalkLazyFSIndirect(t *testing.T) {
	h := newHarness(t)
	mm := h.newMM()
	const base = 0xB00000
	data := make([]byte, pageSz)
	copy(data, leaJmp(0x40))
	o := 0x40
	o += copy(data[o:], []byte{0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0}) // mov %fs:0x28,%rax
	o += copy(data[o:], []byte{0x48, 0x89, 0xc7})                            // mov %rax,%rdi
	copy(data[o:], []byte{0xb8, 0xf4, 1, 0, 0, 0x0f, 0x05, 0xc3})            // syscall 500
	h.mapAt(mm, tlsBase, h.pages(tlsData(), 1), rw)
	h.mapLazyFile(mm, base, data)
	c := h.p.NewContext(pkgcontext.Background())
	defer c.Release()
	ac := newAC(base, 0)
	ac.StateData().Regs.Fs_base = tlsBase
	if nr := h.syscall(c, mm, ac); nr != 500 {
		t.Fatalf("syscall %d, want 500", nr)
	}
	if got := ac.StateData().Regs.Rdi; got != 0x1111 {
		t.Fatalf("%%fs:0x28 = %#x, want 0x1111", got)
	}
	b, _ := mm.as.(*addressSpace).readStub(base+0x40, 9)
	if !bytes.Equal(b, data[0x40:0x49]) {
		t.Errorf("the %%fs instruction was patched: % x", b)
	}
}
