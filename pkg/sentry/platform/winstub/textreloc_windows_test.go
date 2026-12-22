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
	"debug/elf"
	"fmt"
	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	pkgcontext "gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
)

// relocPiece is position-independent code of bigText bytes: an imm site, a
// site whose syscall returns into the text, one that returns into a shared veneer,
// and (rewrite mode) %fs instructions whose windows displace a rip-relative load,
// need a pinned slot, or end in a jcc.
// nr distinguishes the pieces. It returns the code and the offsets of the starts.
func relocPiece(nr byte) (code []byte, noPost, withPost, imm int) {
	a := &asm{}
	for range 64 {
		a.emit(0x90) // (sites in the first bytes of a piece get only the safe patch: zoneNoContext)
	}
	noPost = len(a.b)
	a.emit(0xbf, nr, 0, 0, 0)   // mov edi,nr
	a.emit(0x48, 0x89, 0xf8)    // mov rax,rdi
	a.emit(0x0f, 0x05)          // syscall (veneer)
	a.emit(0x48, 0x89, 0xc7)    // mov rdi,rax
	a.emit(0xb8, 0xf4, 1, 0, 0) // mov eax,500
	a.emit(0x0f, 0x05)          // syscall (imm)
	a.emit(0xeb, 0x00)          // jmp +0: the next instruction is a branch target
	withPost = len(a.b)
	a.emit(0x31, 0xc0)       // xor eax,eax
	a.emit(0x0f, 0x05)       // syscall (shared veneer: returns into it)
	a.emit(0x48, 0x89, 0xc7) // mov rdi,rax
	a.emit(0xb8, 0xf5, 1, 0, 0, 0x0f, 0x05)
	a.emit(0xeb, 0x1e)                         // jmp L (the windows up to L never run)
	a.emit(0x48, 0x8b, 0x05, 0x00, 0x01, 0, 0) // mov rax,[rip+0x100]
	a.emit(0x64, 0x8b, 0x01)                   // mov eax,%fs:(%rcx)
	a.emit(0x90)                               // nop (the next one is a branch target)
	a.emit(0x64, 0x48, 0x8b, 0x00)             // mov %fs:(%rax),%rax
	a.emit(0x48, 0x8b, 0x50, 0x10)             // mov 0x10(%rax),%rdx: at offset 4, a pinned slot (ADR 0026)
	a.emit(0x90)                               // nop
	a.emit(0x64, 0x48, 0x8b, 0x01)             // mov %fs:(%rcx),%rax
	a.emit(0x0f, 0x85, 1, 0, 0, 0)             // jne imm: a window that ends in a jcc
	a.emit(0x90)                               // L
	imm = len(a.b)
	a.emit(0xb8, 39, 0, 0, 0, 0x0f, 0x05) // mov eax,39; syscall
	code = a.b
	for len(code) < bigText {
		code = append(code, 0x90)
	}
	return code, noPost, withPost, imm
}

// patchState is the patch state of as with the parts a comparison can see.
type patchState struct {
	text      [][]byte
	area      []byte
	nsites    int
	vcur      uint64
	fcur      uint64
	ftop      uint64
	gcur      uint64
	pins      fsPins
	siteCache map[uint64]siteInfo
	restartAt map[uint64]uint64
	ud2Sites  map[uint64]bool
	fsCache   map[fsKey]uint64
	fsUD2     map[uint64][]byte
	tails     map[uint64][]byte
	heads     map[uint64][]byte
	edges     map[uint64]edge
	fsVen     []string
	relAt     []relRec
	absAt     []absRec
	shared    []string
}

func stateOf(t *testing.T, mm *testMM, pieces ...uint64) patchState {
	t.Helper()
	as := mm.as.(*addressSpace)
	as.mu.Lock()
	defer as.mu.Unlock()
	s := patchState{nsites: as.nsites, vcur: as.vcur, fcur: as.fcur, ftop: as.ftop, gcur: as.gcur, pins: as.pins,
		siteCache: as.siteCache, restartAt: as.restartAt, ud2Sites: as.ud2Sites, fsCache: as.fsCacheMap(),
		fsUD2: as.fsUD2, tails: as.tails, heads: as.heads, edges: as.edges,
		relAt: slices.Clone(as.relAt), absAt: slices.Clone(as.absAt)}
	for _, lo := range pieces {
		b, ok := as.readStub(lo, bigText)
		if !ok {
			t.Fatalf("cannot read the text at %#x", lo)
		}
		s.text = append(s.text, b)
	}
	for _, r := range as.areaUsed() {
		b, ok := as.readStub(r.lo, int(r.hi-r.lo))
		if !ok {
			t.Fatalf("cannot read the stub area %#x-%#x", r.lo, r.hi)
		}
		s.area = append(s.area, b...)
	}
	for _, v := range as.fsVen {
		s.fsVen = append(s.fsVen, fmt.Sprintf("%#x-%#x w0 %#x jlen %d taken %d %d", v.lo, v.hi, v.w0, v.jlen, v.v.takenV, v.v.takenO))
	}
	for _, sh := range as.shared {
		s.shared = append(s.shared, fmt.Sprintf("%+v", sh))
	}
	slices.SortFunc(s.relAt, func(a, b relRec) int { return int(a.at - b.at) })
	slices.SortFunc(s.absAt, func(a, b absRec) int { return int(a.at - b.at) })
	return s
}

// TestTextRelocate: a piece in each region patched in two address spaces (the
// second keeps the state) is mapped elsewhere in a third, each region by its own
// delta: the cached state is relocated, and it must equal what patching at the new
// places gives (a fourth space with the cache off). The relocated space runs the
// syscalls, a fifth one (another relocation) continues a thread stopped in the
// shared veneer of the third (a fork), and a piece placed out of rel32 reach is
// patched rather than relocated.
func TestTextRelocate(t *testing.T) {
	h := newHarness(t)
	codeLo, noPost, withPost, imm := relocPiece(41)
	codeHi, _, _, _ := relocPiece(42)
	frLo, frHi := h.pages(codeLo, bigText/pageSz), h.pages(codeHi, bigText/pageSz)
	const (
		lo0, hi0 = 0x1000_0000, 0x5000_1230_0000
		lo1, hi1 = 0x1234_5000, 0x5000_2b00_0000 // the new places: other deltas per region
	)
	place := func(mm *testMM, lo, hi uint64) {
		t.Helper()
		h.mapAt(mm, lo, frLo, rx)
		h.mapAt(mm, hi, frHi, rx)
	}
	for i := 0; i < 2; i++ {
		place(h.newMM(), lo0, hi0)
	}
	relocs := h.p.texts.relocs.Load()
	moved := h.newMM()
	place(moved, lo1, hi1)
	if n := h.p.texts.relocs.Load() - relocs; n != 2 {
		t.Fatalf("%d pieces relocated, want 2", n)
	}
	// The cached %fs entries wait unmoved until something reads them.
	mas := moved.as.(*addressSpace)
	mas.mu.Lock()
	if n := len(mas.fsPending); fsCacheLazy && h.p.fsVeneers && n == 0 {
		t.Errorf("no pending %%fs cache entries after a relocation")
	}
	mas.mu.Unlock()
	textCacheOn = false
	fresh := h.newMM()
	place(fresh, lo1, hi1)
	textCacheOn = true
	got, want := stateOf(t, moved, lo1, hi1), stateOf(t, fresh, lo1, hi1)
	if len(want.relAt) == 0 || len(want.absAt) == 0 || len(want.shared) == 0 {
		t.Fatalf("the pieces were not patched as the test needs: %d rel32 jumps, %d addresses in the stub area, %d shared veneers", len(want.relAt), len(want.absAt), len(want.shared))
	}
	if h.p.fsVeneers && len(want.fsVen) != 6 { // (register operands: rewritten in native mode too, ADR 0058)
		t.Fatalf("%d %%fs veneers, want three per piece (rip load, pinned slot, jcc)", len(want.fsVen))
	}
	compareStates(t, got, want)
	if !bytes.Equal(got.text[0], want.text[0]) {
		t.Logf("low piece: % x vs % x", got.text[0][:48], want.text[0][:48])
	}

	// The relocated space runs both pieces.
	cx := h.p.NewContext(pkgcontext.Background())
	defer cx.Release()
	for i, base := range []uint64{lo1, hi1} {
		ac := newAC(base+uint64(noPost), 0)
		for _, w := range []uint64{41 + uint64(i), 500} {
			if nr := h.syscall(cx, moved, ac); nr != w {
				t.Fatalf("piece at %#x: syscall %d, want %d", base, nr, w)
			}
		}
		ac = newAC(base+uint64(imm), 0)
		if nr := h.syscall(cx, moved, ac); nr != 39 {
			t.Fatalf("piece at %#x: imm syscall %d, want 39", base, nr)
		}
	}
	// A thread stopped in the shared veneer continues in another address space
	// that got the same relocation.
	ac := newAC(lo1+uint64(withPost), 0)
	if nr := h.syscall(cx, moved, ac); nr != 0 {
		t.Fatalf("syscall %d, want 0", nr)
	}
	child := h.newMM()
	place(child, lo1, hi1)
	c2 := h.p.NewContext(pkgcontext.Background())
	defer c2.Release()
	ac2 := newAC(0, 0)
	ac2.StateData().Regs = ac.StateData().Regs
	ac2.StateData().Regs.Rax = 77
	if nr := h.syscall(c2, child, ac2); nr != 501 || ac2.StateData().Regs.Rdi != 77 {
		t.Fatalf("child: syscall %d rdi %d, want 501 77", nr, ac2.StateData().Regs.Rdi)
	}

	// A delta of a patch that patched text again in place (fixHead) is not relocated.
	oas := moved.as.(*addressSpace)
	oas.mu.Lock()
	n, why := oas.relocSnap(&patchSnap{inPlace: true}, [2]uint64{lo1 - lo0, hi1 - hi0})
	oas.mu.Unlock()
	if n != nil || why != "text patched again in place" {
		t.Fatalf("a state patched in place was relocated (%q)", why)
	}

	// Out of rel32 reach of the stub area (still the low region): patched.
	far := h.newMM()
	relocs = h.p.texts.relocs.Load()
	h.mapAt(far, 0xA000_0000, frLo, rx)
	h.mapAt(far, hi1, frHi, rx)
	if n := h.p.texts.relocs.Load() - relocs; n != 0 {
		t.Fatalf("a piece out of reach was relocated")
	}
	ac = newAC(0xA000_0000+uint64(noPost), 0)
	for _, w := range []uint64{41, 500} {
		if nr := h.syscall(cx, far, ac); nr != w {
			t.Fatalf("piece out of reach: syscall %d, want %d", nr, w)
		}
	}
}

// compareStates reports how the state of a relocated address space differs from
// that of one that patched at the same places.
func compareStates(t *testing.T, got, want patchState) {
	t.Helper()
	for _, c := range []struct {
		name string
		g, w any
	}{
		{"cursors", []any{got.nsites, got.vcur, got.fcur, got.ftop, got.gcur}, []any{want.nsites, want.vcur, want.fcur, want.ftop, want.gcur}},
		{"siteCache", got.siteCache, want.siteCache}, {"restartAt", got.restartAt, want.restartAt},
		{"ud2Sites", got.ud2Sites, want.ud2Sites}, {"fsCache", got.fsCache, want.fsCache}, {"fsUD2", got.fsUD2, want.fsUD2},
		{"tails", got.tails, want.tails}, {"heads", got.heads, want.heads}, {"edges", got.edges, want.edges},
		{"fsVen", got.fsVen, want.fsVen}, {"relAt", got.relAt, want.relAt}, // (absAt: not kept after a patch; the area bytes hold the fields)
		{"shared", got.shared, want.shared},
	} {
		if !reflect.DeepEqual(c.g, c.w) && !(reflect.ValueOf(c.g).Len() == 0 && reflect.ValueOf(c.w).Len() == 0) {
			t.Errorf("%s differs: relocated %v, patched %v", c.name, c.g, c.w)
		}
	}
	for i := range got.text {
		if !bytes.Equal(got.text[i], want.text[i]) {
			t.Errorf("text of piece %d differs", i)
		}
	}
	if a, b := got.area, want.area; !bytes.Equal(a, b) {
		t.Errorf("the used stub area differs (%d and %d bytes)", len(a), len(b))
		for j := range min(len(a), len(b)) {
			if a[j] != b[j] {
				t.Logf("first difference at byte %d: % x vs % x", j, a[j:min(j+16, len(a))], b[j:min(j+16, len(b))])
				break
			}
		}
	}
}

// TestTextRelocateOntoAnother: two pieces with the same bytes, the region's delta
// apart, so that the first one's shared veneer moves to where the second one's
// was in the cached state. The relocated state must still equal a fresh patch, and
// both sites must continue in their own veneers.
func TestTextRelocateOntoAnother(t *testing.T) {
	h := newHarness(t)
	code, _, withPost, _ := relocPiece(41)
	fr := h.pages(code, bigText/pageSz)
	const lo, dd = 0x1000_0000, 0x10_0000
	place := func(mm *testMM, base uint64) {
		t.Helper()
		h.mapAt(mm, base, fr, rx)
		h.mapAt(mm, base+dd, fr, rx)
	}
	for i := 0; i < 2; i++ {
		place(h.newMM(), lo)
	}
	relocs := h.p.texts.relocs.Load()
	moved := h.newMM()
	place(moved, lo+dd)
	if n := h.p.texts.relocs.Load() - relocs; n != 2 {
		t.Fatalf("%d pieces relocated, want 2", n)
	}
	textCacheOn = false
	fresh := h.newMM()
	place(fresh, lo+dd)
	textCacheOn = true
	got, want := stateOf(t, moved, lo+dd, lo+2*dd), stateOf(t, fresh, lo+dd, lo+2*dd)
	if len(want.shared) != 2 {
		t.Fatalf("%d shared veneers, want 2", len(want.shared))
	}
	compareStates(t, got, want)
	cx := h.p.NewContext(pkgcontext.Background())
	defer cx.Release()
	for _, base := range []uint64{lo + dd, lo + 2*dd} {
		ac := newAC(base+uint64(withPost), 0)
		if nr := h.syscall(cx, moved, ac); nr != 0 {
			t.Fatalf("piece at %#x: syscall %d, want 0", base, nr)
		}
		ac.StateData().Regs.Rax = 77
		if nr := h.syscall(cx, moved, ac); nr != 501 || ac.StateData().Regs.Rdi != 77 {
			t.Fatalf("piece at %#x: syscall %d rdi %d, want 501 77", base, nr, ac.StateData().Regs.Rdi)
		}
	}
}

// relocBinaries returns the executable segments of the ELF files in
// WINSTUB_RELOC_BINARIES (CI fetches libc, the dynamic loader, libm, busybox and
// python3; every one must be there), zero padded to whole pages.
func relocBinaries(t *testing.T) [][]byte {
	var out [][]byte
	for _, f := range strings.Fields(os.Getenv("WINSTUB_RELOC_BINARIES")) {
		e, err := elf.Open(f)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, p := range e.Progs {
			if p.Type != elf.PT_LOAD || p.Flags&elf.PF_X == 0 {
				continue
			}
			b := make([]byte, (p.Filesz+pageSz-1)&^(pageSz-1))
			if _, err := p.ReadAt(b[:p.Filesz], 0); err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			out = append(out, b)
		}
		e.Close()
	}
	if len(out) == 0 {
		t.Skip("WINSTUB_RELOC_BINARIES names no ELF files")
	}
	return out
}

// TestTextRelocateBinaries: the texts of real programs, the first in the low region
// (an executable) and the rest in the high one (libraries), two of them in halves
// that meet (upper half first), then the last one unmapped and mapped again, are mapped in two address spaces at one set of bases and then in a
// third at other bases, where every piece is a relocated hit. The second space at
// the first bases takes every piece from the cache unmoved and must equal the first. After every step its
// state and all its text must equal a fresh patch at the new places (cache off), and
// a hit must not write more of the stub area than the fresh patch of that step added:
// a hit applies what its patch changed, not the whole state (ADR 0034). (The harness
// checks every delta against a full comparison.)
func TestTextRelocateBinaries(t *testing.T) {
	texts := relocBinaries(t)
	h := newHarness(t)
	type piece struct {
		fr  memmap.FileRange
		off uint64 // from the region's base
		r   int
		n   uint64
	}
	// The executable and the largest library are mapped as two adjacent halves,
	// the upper one first: the lower one then decodes the seam again (reseam) and
	// patches the upper one in place.
	big := 1
	for i := range texts {
		if i > 0 && len(texts[i]) > len(texts[big]) {
			big = i
		}
	}
	var ps []piece
	var hiOff uint64
	for i, b := range texts {
		r, off := 0, uint64(0)
		if i > 0 {
			r, off = 1, hiOff
			hiOff += (uint64(len(b)) + 2<<20) &^ (1<<20 - 1)
		}
		if i != 0 && i != big {
			ps = append(ps, piece{fr: h.pages(b, len(b)/pageSz), off: off, r: r, n: uint64(len(b))})
			continue
		}
		mid := len(b) / 2 &^ (pageSz - 1)
		ps = append(ps,
			piece{fr: h.pages(b[mid:], (len(b)-mid)/pageSz), off: off + uint64(mid), r: r, n: uint64(len(b) - mid)},
			piece{fr: h.pages(b[:mid], mid/pageSz), off: off, r: r, n: uint64(mid)})
	}
	const (
		lo0, hi0 = 0x1000_0000, 0x5000_1230_0000
		lo1, hi1 = 0x1234_5000, 0x5000_2b00_0000
	)
	// The steps: map each piece, then unmap the last and map it again.
	type step struct {
		p     int
		unmap bool
	}
	var steps []step
	for i := range ps {
		steps = append(steps, step{p: i})
	}
	last := len(ps) - 1
	steps = append(steps, step{p: last, unmap: true}, step{p: last})
	addr := func(p piece, lo, hi uint64) uint64 {
		if p.r == 0 {
			return lo + p.off
		}
		return hi + p.off
	}
	do := func(mm *testMM, s step, lo, hi uint64) {
		t.Helper()
		p := ps[s.p]
		if s.unmap {
			mm.as.Unmap(hostarch.Addr(addr(p, lo, hi)), p.n)
			return
		}
		h.mapAt(mm, addr(p, lo, hi), p.fr, rx)
	}
	mappedAt := func(mapped map[int]bool, lo, hi uint64) []rng {
		var at []rng
		for j, p := range ps {
			if mapped[j] {
				a := addr(p, lo, hi)
				at = append(at, rng{a, a + p.n})
			}
		}
		return at
	}
	// The first space patches, the second takes every piece from the cache at the
	// same bases: after every step the two must be the same.
	first, second := h.newMM(), h.newMM()
	mapped0 := map[int]bool{}
	for i, s := range steps {
		do(first, s, lo0, hi0)
		hits := h.p.texts.hits.Load()
		do(second, s, lo0, hi0)
		if n := h.p.texts.hits.Load() - hits; !s.unmap && n != 1 {
			t.Fatalf("step %d (piece %d): %d cached patches at the same bases, want 1", i, s.p, n)
		}
		mapped0[s.p] = !s.unmap
		at := mappedAt(mapped0, lo0, hi0)
		was := t.Failed()
		compareStates(t, stateAt(t, second, at), stateAt(t, first, at))
		if t.Failed() && !was {
			t.Fatalf("step %d (piece %d): the state of the cached patch differs from the patch", i, s.p)
		}
	}
	areaBytes := func(mm *testMM) uint64 {
		as := mm.as.(*addressSpace)
		as.mu.Lock()
		defer as.mu.Unlock()
		n := uint64(0)
		for _, r := range as.areaUsed() {
			n += r.hi - r.lo
		}
		return n
	}
	moved, fresh := h.newMM(), h.newMM()
	mapped := map[int]bool{}
	for i, s := range steps {
		relocs, hit := h.p.texts.relocs.Load(), h.p.texts.areaHit.Load()
		do(moved, s, lo1, hi1)
		if n := h.p.texts.relocs.Load() - relocs; !s.unmap && n != 1 {
			t.Fatalf("step %d (piece %d): %d relocated patches, want 1", i, s.p, n)
		}
		hit = h.p.texts.areaHit.Load() - hit
		textCacheOn = false
		before := areaBytes(fresh)
		do(fresh, s, lo1, hi1)
		grew := areaBytes(fresh) - before
		textCacheOn = true
		mapped[s.p] = !s.unmap
		at := mappedAt(mapped, lo1, hi1)
		got, want := stateAt(t, moved, at), stateAt(t, fresh, at)
		was := t.Failed()
		compareStates(t, got, want)
		if t.Failed() && !was {
			t.Fatalf("step %d (piece %d of %d bytes, unmap %v): the relocated state differs", i, s.p, ps[s.p].n, s.unmap)
		}
		// (The delta also holds bytes its patch wrote again where they were, such
		// as a trap entry it reused: a few per piece.)
		t.Logf("step %d (piece %d): the hit wrote %d bytes of the stub area, the fresh patch added %d", i, s.p, hit, grew)
		if !s.unmap && hit > grew+256 {
			t.Errorf("step %d (piece %d): the hit wrote %d bytes of the stub area, the fresh patch added %d (of %d)", i, s.p, hit, grew, areaBytes(fresh))
		}
	}
}

// stateAt is stateOf with whole pieces.
func stateAt(t *testing.T, mm *testMM, at []rng) patchState {
	t.Helper()
	s := stateOf(t, mm)
	as := mm.as.(*addressSpace)
	for _, r := range at {
		b, ok := as.readStub(r.lo, int(r.hi-r.lo))
		if !ok {
			t.Fatalf("cannot read the text at %#x", r.lo)
		}
		s.text = append(s.text, b)
	}
	return s
}

// TestTextFixHeadDelta: two pages mapped as one text, the lower one unmapped (the
// upper one, starting with 05, keeps no original start) and a page ending with 0f
// mapped below: that patch rewrites the start of the upper page in place
// (fixHead, as in TestSplitSyscallAfterUnmap). Its delta is taken at the same bases
// (the state must equal the space that patched, and the syscalls run) and refused
// at other bases, where the page is patched again and must equal a fresh patch.
func TestTextFixHeadDelta(t *testing.T) {
	h := newHarness(t)
	two := h.pages(append(splitPage(nil, nil), splitPage([]byte{0x05, 0xb8, 0xf4, 1, 0, 0, 0x0f, 0x05}, nil)...), 2)
	low := h.pages(splitPage([]byte{0xb8, 41, 0, 0, 0}, []byte{0x0f}), 1)
	place := func(mm *testMM, base uint64) {
		t.Helper()
		h.mapAt(mm, base, two, rx)
		mm.as.Unmap(hostarch.Addr(base), pageSz)
		h.mapAt(mm, base, low, rx)
	}
	run := func(mm *testMM, base uint64) {
		t.Helper()
		c := h.p.NewContext(pkgcontext.Background())
		defer c.Release()
		ac := newAC(base, 0)
		for _, want := range []uint64{41, 500} {
			if nr := h.syscall(c, mm, ac); nr != want {
				t.Fatalf("at %#x: syscall %d, want %d", base, nr, want)
			}
		}
	}
	at := func(base uint64) []rng { return []rng{{base, base + 2*pageSz}} }
	first := h.newMM()
	place(first, textBase)
	hits := h.p.texts.hits.Load()
	second := h.newMM()
	place(second, textBase)
	if n := h.p.texts.hits.Load() - hits; n != 2 {
		t.Fatalf("%d cached patches, want 2", n)
	}
	compareStates(t, stateAt(t, second, at(textBase)), stateAt(t, first, at(textBase)))
	run(second, textBase)

	const other = textBase + 0x100000
	relocs := h.p.texts.relocs.Load()
	moved := h.newMM()
	place(moved, other)
	if n := h.p.texts.relocs.Load() - relocs; n != 1 {
		t.Fatalf("%d relocated patches, want 1 (the two pages; the lower page's delta ran fixHead)", n)
	}
	textCacheOn = false
	fresh := h.newMM()
	place(fresh, other)
	textCacheOn = true
	compareStates(t, stateAt(t, moved, at(other)), stateAt(t, fresh, at(other)))
	run(moved, other)
}

// TestTextHitFault: a hit that fails while its stub area or text is being put in
// place ends the address space instead of leaving a state that describes bytes
// that are not there.
func TestTextHitFault(t *testing.T) {
	code, _, _, _ := relocPiece(41)
	for _, step := range []string{"area", "text"} {
		t.Run(step, func(t *testing.T) {
			h := newHarness(t)
			fr := h.pages(code, bigText/pageSz)
			h.mapAt(h.newMM(), textBase, fr, rx)
			mm := h.newMM()
			hitFault = step
			err := mm.as.MapFile(hostarch.Addr(textBase), h.mf, fr, rx, false)
			hitFault = ""
			if err == nil {
				t.Fatalf("the hit did not fail")
			}
			if !mm.as.(*addressSpace).dead.Load() {
				t.Fatalf("the address space lives on after a failed hit (%v)", err)
			}
			if err := mm.as.MapFile(hostarch.Addr(textBase+bigText), h.mf, fr, rx, false); err == nil {
				t.Fatalf("a later map of the ended address space worked")
			}
		})
	}
}

// TestTextRelocateOverflow: with the shared veneer area full, the veneers go to
// its overflow (ADR 0073); a relocated state equals a fresh patch at the new
// places, and a thread stopped in an overflow veneer continues in another address
// space with the same relocation (a fork).
func TestTextRelocateOverflow(t *testing.T) {
	h := newHarness(t)
	r := &h.p.veneers
	r.mu.Lock()
	top := veneerTop
	if r.next == 0 {
		r.next = stubasm.VeneersShared
	}
	veneerTop = r.next // (full)
	r.mu.Unlock()
	defer func() { veneerTop = top }()
	codeLo, _, withPost, _ := relocPiece(41)
	codeHi, _, _, _ := relocPiece(42)
	frLo, frHi := h.pages(codeLo, bigText/pageSz), h.pages(codeHi, bigText/pageSz)
	const (
		lo0, hi0 = 0x1000_0000, 0x5000_1230_0000
		lo1, hi1 = 0x1234_5000, 0x5000_2b00_0000
	)
	place := func(mm *testMM, lo, hi uint64) {
		t.Helper()
		h.mapAt(mm, lo, frLo, rx)
		h.mapAt(mm, hi, frHi, rx)
	}
	for i := 0; i < 2; i++ {
		place(h.newMM(), lo0, hi0)
	}
	relocs := h.p.texts.relocs.Load()
	moved := h.newMM()
	place(moved, lo1, hi1)
	if n := h.p.texts.relocs.Load() - relocs; n != 2 {
		t.Fatalf("%d pieces relocated, want 2", n)
	}
	textCacheOn = false
	fresh := h.newMM()
	place(fresh, lo1, hi1)
	textCacheOn = true
	got, want := stateOf(t, moved, lo1, hi1), stateOf(t, fresh, lo1, hi1)
	if len(want.shared) == 0 {
		t.Fatalf("no shared veneers")
	}
	for _, mm := range []*testMM{moved, fresh} {
		as := mm.as.(*addressSpace)
		as.mu.Lock()
		for _, sh := range as.shared {
			if !inOverflow(sh.va, sh.vlen) {
				t.Errorf("shared veneer at %#x, not in the overflow", sh.va)
			}
		}
		as.mu.Unlock()
	}
	compareStates(t, got, want)

	cx := h.p.NewContext(pkgcontext.Background())
	defer cx.Release()
	ac := newAC(lo1+uint64(withPost), 0)
	if nr := h.syscall(cx, moved, ac); nr != 0 {
		t.Fatalf("syscall %d, want 0", nr)
	}
	if rip := ac.StateData().Regs.Rip; rip < stubasm.VeneersShared2 || rip >= stubasm.VeneersShared2+stubasm.VeneersShared2Size {
		t.Fatalf("the thread stopped at %#x, not in the overflow", rip)
	}
	child := h.newMM()
	place(child, lo1, hi1)
	c2 := h.p.NewContext(pkgcontext.Background())
	defer c2.Release()
	ac2 := newAC(0, 0)
	ac2.StateData().Regs = ac.StateData().Regs
	ac2.StateData().Regs.Rax = 77
	if nr := h.syscall(c2, child, ac2); nr != 501 || ac2.StateData().Regs.Rdi != 77 {
		t.Fatalf("child: syscall %d rdi %d, want 501 77", nr, ac2.StateData().Regs.Rdi)
	}
}
