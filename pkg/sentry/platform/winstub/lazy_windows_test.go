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
	"testing"

	pkgcontext "gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// mapAnon maps fr at addr as lazily patched text (platform.LazyTextMapper).
func (h *harness) mapAnon(mm *testMM, addr uint64, fr memmap.FileRange, at hostarch.AccessType) {
	h.t.Helper()
	am, ok := mm.as.(platform.LazyTextMapper)
	if !ok {
		h.t.Fatalf("the address space does not implement platform.LazyTextMapper")
	}
	if err := am.MapFileLazy(hostarch.Addr(addr), h.mf, fr, at, false, false); err != nil {
		h.t.Fatalf("MapFileLazy(%#x, %v, %v): %v", addr, fr, at, err)
	}
}

// TestLazyAnonText: anonymous memory made read-execute is patched one page at a
// time, when the page is first run (ADR 0047). A page never run keeps the guest's
// bytes; mapping the pages read-write and read-execute again makes them lazy again.
func TestLazyAnonText(t *testing.T) {
	h := newHarness(t)
	mm := h.newMM()
	as := mm.as.(*addressSpace)
	const base = 0xB00000
	// Page 0: mov $39,%eax; syscall; ret. Page 1: a blob of syscalls and %fs loads
	// (data, as far as page 0's code is concerned).
	code := []byte{0xb8, 39, 0, 0, 0, 0x0f, 0x05, 0xc3}
	blob := bytes.Repeat([]byte{0xb8, 39, 0, 0, 0, 0x0f, 0x05, 0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0, 0x90}, 12)
	data := make([]byte, 2*pageSz)
	copy(data, code)
	copy(data[pageSz:], blob)
	fr := h.pages(data, 2)
	same := func(what string, page int) bool {
		t.Helper()
		b, ok := as.readStub(base+uint64(page)*pageSz, pageSz)
		if !ok {
			t.Fatalf("%s: page %d is not readable", what, page)
		}
		return bytes.Equal(b, data[page*pageSz:(page+1)*pageSz])
	}
	c := h.p.NewContext(pkgcontext.Background())
	defer c.Release()
	run := func(what string, page int) {
		t.Helper()
		ac := newAC(base+uint64(page)*pageSz, 0)
		if nr := h.syscall(c, mm, ac); nr != 39 {
			t.Fatalf("%s: syscall %d, want 39", what, nr)
		}
	}
	check := func(what string, patched0, patched1 bool) {
		t.Helper()
		if got := !same(what, 0); got != patched0 {
			t.Fatalf("%s: page 0 patched = %v, want %v", what, got, patched0)
		}
		if got := !same(what, 1); got != patched1 {
			t.Fatalf("%s: page 1 patched = %v, want %v", what, got, patched1)
		}
	}
	h.mapAnon(mm, base, fr, rx)
	check("mapped", false, false)
	run("page 0", 0)
	check("after running page 0", true, false)
	run("page 1", 1)
	check("after running page 1", true, true)
	// Back to read-write and to read-execute: lazy again.
	h.mapAt(mm, base, fr, rw)
	check("read-write", false, false)
	h.mapAnon(mm, base, fr, rx)
	check("mapped again", false, false)
	run("page 0 again", 0)
	check("after running page 0 again", true, false)
	// A syscall in page 1, run first this time.
	h.mapAt(mm, base, fr, rw)
	h.mapAnon(mm, base, fr, rx)
	run("page 1 first", 1)
	check("after running page 1 first", false, true)
}

// TestLazyFileText: the text of a file that is not the memory file (an image
// mapping) is lazy too: copied into private memory, mapped read-only, and a page
// patched when it first runs.
func TestLazyFileText(t *testing.T) {
	h := newHarness(t)
	mm := h.newMM()
	as := mm.as.(*addressSpace)
	const base = 0xB00000
	code := []byte{0xb8, 39, 0, 0, 0, 0x0f, 0x05, 0xc3}
	blob := bytes.Repeat([]byte{0xb8, 39, 0, 0, 0, 0x0f, 0x05, 0x90}, 16)
	data := make([]byte, 2*pageSz)
	copy(data, code)
	copy(data[pageSz:], blob)
	f := &bytesFile{data: data}
	lm := mm.as.(platform.LazyTextMapper)
	if err := lm.MapFileLazy(base, f, memmap.FileRange{Start: 0, End: 2 * pageSz}, rx, false, true); err != nil {
		t.Fatalf("MapFileLazy: %v", err)
	}
	patched := func(page int) bool {
		t.Helper()
		b, ok := as.readStub(base+uint64(page)*pageSz, pageSz)
		if !ok {
			t.Fatalf("page %d is not readable", page)
		}
		return !bytes.Equal(b, data[page*pageSz:(page+1)*pageSz])
	}
	if patched(0) || patched(1) {
		t.Fatalf("patched when mapped")
	}
	c := h.p.NewContext(pkgcontext.Background())
	defer c.Release()
	ac := newAC(base, 0)
	if nr := h.syscall(c, mm, ac); nr != 39 {
		t.Fatalf("syscall %d, want 39", nr)
	}
	if !patched(0) || patched(1) {
		t.Fatalf("after running page 0: patched = %v %v, want true false", patched(0), patched(1))
	}
}

// TestLazyAnonEntryBoundary: the first fetch of a lazy anonymous page is an
// instruction start, and the page's sweep resumes there. UPX's stage 2 writes its
// hatch (syscall; pop %rdx; ret) right after the data at the end of the program's
// text segment and jumps to it first. Decoded from the page start, `00 b8 26 20 00 0f`
// is one instruction (add %bh,0xf002026(%rax)) that swallows the syscall's 0f, so
// the syscall ran unpatched (upx 4.2.4 itself, podman-portable workload goupx).
func TestLazyAnonEntryBoundary(t *testing.T) {
	h := newHarness(t)
	mm := h.newMM()
	const base = 0xB00000
	const at = 0xae4 // the hatch, as in upx 4.2.4 at 0x5feae4
	data := make([]byte, pageSz)
	copy(data[at-5:], []byte{0x00, 0xb8, 0x26, 0x20, 0x00, 0x0f, 0x05, 0x5a, 0xc3})
	fr := h.pages(data, 1)
	h.mapAnon(mm, base, fr, rx)
	c := h.p.NewContext(pkgcontext.Background())
	defer c.Release()
	ac := newAC(base+at, 0)
	ac.StateData().Regs.Rax = 39
	if nr := h.syscall(c, mm, ac); nr != 39 {
		t.Fatalf("syscall %d, want 39", nr)
	}
}

// TestLazyAnonFSData: an %fs look-alike in a lazy anonymous page that runs code
// keeps its bytes (ADR 0053): a decompressed program's read-only data and exception
// tables share its text pages, and UPX's tool failed in the rewrite modes when
// they were patched. A real %fs instruction there faults and fsFault runs it.
func TestLazyAnonFSData(t *testing.T) {
	h := newHarness(t)
	mm := h.newMM()
	as := mm.as.(*addressSpace)
	const base = 0xB00000
	const data, entry = 0x100, 0x200
	look := []byte{0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0} // mov %fs:0x28,%rax, in step with the sweep
	page := make([]byte, pageSz)
	copy(page[data:], look)
	copy(page[entry:], []byte{0xb8, 39, 0, 0, 0, 0x0f, 0x05, 0xc3})
	fr := h.pages(page, 1)
	h.mapAnon(mm, base, fr, rx)
	c := h.p.NewContext(pkgcontext.Background())
	defer c.Release()
	if nr := h.syscall(c, mm, newAC(base+entry, 0)); nr != 39 {
		t.Fatalf("syscall %d, want 39", nr)
	}
	b, ok := as.readStub(base+data, len(look))
	if !ok {
		t.Fatalf("page not readable")
	}
	if !bytes.Equal(b, look) {
		t.Fatalf("the %%fs look-alike changed: % x, want % x", b, look)
	}
}
