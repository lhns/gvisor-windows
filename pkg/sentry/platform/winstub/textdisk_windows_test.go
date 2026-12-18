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
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	pkgcontext "gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
)

// Tests of the patched-text cache on disk (ADR 0067).

func diskDir(t *testing.T) string { return filepath.Join(t.TempDir(), "patchcache") }

func resetHostFolders(t *testing.T) {
	t.Helper()
	clear := func() {
		hostFolders.Lock()
		hostFolders.paths, hostFolders.reserve = nil, 0
		hostFolders.Unlock()
	}
	clear()
	t.Cleanup(clear)
}

// diskHarness starts a platform whose text cache is kept in dir (as the launcher sets
// WINSTUB_TEXTCACHE_DIR); the cache is closed (flushed, its files released) at the end.
func diskHarness(t *testing.T, dir string) *harness {
	t.Helper()
	resetHostFolders(t)
	t.Setenv("WINSTUB_TEXTCACHE_DIR", dir)
	h := newHarness(t)
	t.Cleanup(func() { h.p.texts.disk.close() })
	return h
}

// diskProgram maps n pieces (relocPiece, the syscall numbers nr, nr+1, ...) one after
// the other in a new address space: a chain of histories.
func diskProgram(h *harness, nr, n int) (*testMM, []uint64) {
	mm := h.newMM()
	var at []uint64
	for i := 0; i < n; i++ {
		code, _, _, _ := relocPiece(byte(nr + i))
		lo := 0x1000_0000 + uint64(i)*0x20000
		h.mapAt(mm, lo, h.pages(code, bigText/pageSz), rx)
		at = append(at, lo)
	}
	return mm, at
}

// diskState is stateOf with the parts the relocation test leaves out, and the shared
// veneers without their registry entries (platforms have their own).
func diskState(t *testing.T, mm *testMM, at []uint64) (patchState, string) {
	t.Helper()
	s := stateOf(t, mm, at...)
	as := mm.as.(*addressSpace)
	as.mu.Lock()
	defer as.mu.Unlock()
	s.shared = nil
	for _, sh := range as.shared {
		s.shared = append(s.shared, fmt.Sprintf("w0 %#x va %#x vlen %d post %#x slot %#x window %x", sh.w0, sh.va, sh.vlen, sh.post, sh.slot, sh.window))
	}
	extra := fmt.Sprintf("hist %x bases %#x tailExact %v fsSplit %v fsWhy %v textData %v", as.hist, as.bases, as.tailExact, as.fsSplit, as.fsWhy, as.textData)
	return s, extra
}

// runPiece runs the first two syscalls of piece nr at lo.
func runPiece(t *testing.T, h *harness, mm *testMM, lo uint64, nr int) {
	t.Helper()
	_, noPost, _, _ := relocPiece(byte(nr))
	cx := h.p.NewContext(pkgcontext.Background())
	defer cx.Release()
	ac := newAC(lo+uint64(noPost), 0)
	for _, want := range []uint64{uint64(nr), 500} {
		if got := h.syscall(cx, mm, ac); got != want {
			t.Fatalf("syscall %d, want %d", got, want)
		}
	}
}

// stored runs a program in a platform on dir, ends the platform's cache (what an engine
// stop does) and returns the state the first address space reached.
func storeProgram(t *testing.T, dir string, nr, n int) (patchState, string) {
	t.Helper()
	h := diskHarness(t, dir)
	d := h.p.texts.disk
	if d == nil {
		t.Fatalf("the text cache on disk is off")
	}
	mm, at := diskProgram(h, nr, n)
	d.flush(30 * time.Second)
	if got := d.writes.Load(); got != uint64(n) {
		t.Fatalf("%d entries written, want %d (%d dropped)", got, n, d.drops.Load())
	}
	s, extra := diskState(t, mm, at)
	d.close()
	return s, extra
}

func noRefusals(t *testing.T, d *diskCache) {
	t.Helper()
	for i := range d.refused {
		if n := d.refused[i].Load(); n != 0 {
			t.Errorf("%d entries refused: %s", n, refuseNames[i])
		}
	}
}

// TestDiskRestart: a second platform on the folder of the first (an engine restart)
// takes what the first stored. The address space that got it from disk is in the
// state of the one that patched it (the deltas are checked against the full state, and
// the state is compared with the first's, which no delta comparison sees), and runs.
func TestDiskRestart(t *testing.T) {
	dir := diskDir(t)
	const n = 3
	want, wantExtra := storeProgram(t, dir, 41, n)

	h := diskHarness(t, dir)
	d := h.p.texts.disk
	if d == nil {
		t.Fatalf("the text cache on disk is off")
	}
	if len(d.idx) != n {
		t.Fatalf("%d entries in the index at start, want %d", len(d.idx), n)
	}
	mm, at := diskProgram(h, 41, n)
	if got := d.hits.Load(); got != n {
		t.Fatalf("%d disk hits, want %d", got, n)
	}
	noRefusals(t, d)
	if got := h.p.texts.hits.Load(); got != n {
		t.Fatalf("%d patches taken from the cache, want %d", got, n)
	}
	got, gotExtra := diskState(t, mm, at)
	if len(want.relAt) == 0 || len(want.shared) == 0 {
		t.Fatalf("the pieces were not patched as the test needs: %d rel32 jumps, %d shared veneers", len(want.relAt), len(want.shared))
	}
	compareStates(t, got, want)
	if gotExtra != wantExtra {
		t.Errorf("state differs:\n%s\nwant\n%s", gotExtra, wantExtra)
	}
	runPiece(t, h, mm, at[0], 41)
	runPiece(t, h, mm, at[2], 43)

	// What was loaded keeps its serial (the nonce of the first start) and is not written again.
	h.p.texts.mu.Lock()
	for _, es := range h.p.texts.m {
		for _, e := range es {
			if !e.fromDisk || e.serial.nonce == 0 || e.serial.nonce == h.p.texts.nonce {
				t.Errorf("entry %+v: fromDisk %v, serial %+v, this start's nonce %#x", e.key.hist[:2], e.fromDisk, e.serial, h.p.texts.nonce)
			}
		}
	}
	h.p.texts.mu.Unlock()
	d.flush(10 * time.Second)
	if w := d.writes.Load(); w != 0 {
		t.Errorf("%d entries written again", w)
	}
	// A third start finds the same cache (the second changed nothing).
	d.close()
	h3 := diskHarness(t, dir)
	mm3, at3 := diskProgram(h3, 41, n)
	if got := h3.p.texts.disk.hits.Load(); got != n {
		t.Fatalf("third start: %d disk hits, want %d", got, n)
	}
	if s3, extra3 := diskState(t, mm3, at3); extra3 != wantExtra {
		t.Errorf("third start: state differs:\n%s\nwant\n%s", extra3, wantExtra)
	} else {
		compareStates(t, s3, want)
	}
}

// TestDiskRefusals: what cannot be checked is never used; the text is patched as
// without the cache, and the entry is counted.
func TestDiskRefusals(t *testing.T) {
	const n = 3
	firstRecord := func(t *testing.T, dir string) (path string, b []byte, body int) {
		t.Helper()
		path = filepath.Join(dir, "seg-00001.bin")
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return path, b, 8 + int(binary.LittleEndian.Uint32(b)) + int(binary.LittleEndian.Uint32(b[4:]))/2
	}
	for _, tc := range []struct {
		name   string
		damage func(t *testing.T, dir string)
		hits   uint64
		why    int
		n      uint64
	}{
		{"flipped byte", func(t *testing.T, dir string) {
			path, b, mid := firstRecord(t, dir)
			b[mid] ^= 0x40
			if err := os.WriteFile(path, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}, 0, refMAC, 1},
		{"flipped byte of the key", func(t *testing.T, dir string) {
			path, b, _ := firstRecord(t, dir)
			b[12] ^= 1
			if err := os.WriteFile(path, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}, 0, refMAC, 1},
		{"truncated file", func(t *testing.T, dir string) {
			if err := os.Truncate(filepath.Join(dir, "seg-00001.bin"), 100); err != nil {
				t.Fatal(err)
			}
		}, 0, refRead, n},
		{"torn last entry", func(t *testing.T, dir string) {
			path := filepath.Join(dir, "seg-00001.bin")
			fi, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Truncate(path, fi.Size()-10); err != nil {
				t.Fatal(err)
			}
		}, n - 1, refRead, 1},
		{"another install key", func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, diskKeyFile)); err != nil {
				t.Fatal(err)
			}
		}, 0, refMAC, 1}, // (the index does not check: the folder is emptied)
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := diskDir(t)
			storeProgram(t, dir, 41, n)
			tc.damage(t, dir)
			h := diskHarness(t, dir)
			d := h.p.texts.disk
			if d == nil {
				t.Fatalf("the text cache on disk is off")
			}
			mm, at := diskProgram(h, 41, n)
			if got := d.hits.Load(); got != tc.hits {
				t.Errorf("%d disk hits, want %d", got, tc.hits)
			}
			if got := d.refused[tc.why].Load(); got != tc.n {
				t.Errorf("%d entries refused for %q, want %d", got, refuseNames[tc.why], tc.n)
			}
			runPiece(t, h, mm, at[0], 41)
		})
	}

	t.Run("a locked file is a miss", func(t *testing.T) {
		dir := diskDir(t)
		storeProgram(t, dir, 41, n)
		name, _ := windows.UTF16PtrFromString(filepath.Join(dir, "seg-00001.bin"))
		lock, err := windows.CreateFile(name, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(lock)
		h := diskHarness(t, dir)
		mm, at := diskProgram(h, 41, n)
		if d := h.p.texts.disk; d.hits.Load() != 0 || d.refused[refRead].Load() == 0 {
			t.Errorf("a locked segment: %d hits, %d unreadable", d.hits.Load(), d.refused[refRead].Load())
		}
		runPiece(t, h, mm, at[0], 41)
	})

	t.Run("another key for the entries", func(t *testing.T) {
		dir := diskDir(t)
		storeProgram(t, dir, 41, n)
		h := diskHarness(t, dir)
		d := h.p.texts.disk
		d.key = bytes.Repeat([]byte{7}, 32) // (an entry made under another install key)
		diskProgram(h, 41, n)
		if d.hits.Load() != 0 || d.refused[refMAC].Load() != 1 {
			t.Errorf("%d hits, %d refused by MAC", d.hits.Load(), d.refused[refMAC].Load())
		}
	})

	t.Run("key mismatch", func(t *testing.T) {
		dir := diskDir(t)
		storeProgram(t, dir, 41, n)
		h := diskHarness(t, dir)
		d := h.p.texts.disk
		var ref *diskRef
		for _, rs := range d.idx {
			ref = rs[0]
			break
		}
		if ref == nil {
			t.Fatalf("no entry in the index")
		}
		// The record is intact (its MAC holds) but is not the one that was looked up.
		other := ref.key
		other.hi++
		if e, why := d.load(ref, encodeKey(other)); e != nil || why != refKey {
			t.Errorf("an entry under another key: %v, %v; want a key mismatch", e, why)
		}
		if e, why := d.load(ref, encodeKey(ref.key)); e == nil || why != -1 {
			t.Errorf("the entry under its own key: %v, %v", e, why)
		} else {
			e.release()
		}
	})

	t.Run("a shared veneer that is gone", func(t *testing.T) {
		dir := diskDir(t)
		storeProgram(t, dir, 41, n)
		h := diskHarness(t, dir)
		r := &h.p.veneers
		r.mu.Lock()
		if len(r.m) == 0 {
			r.mu.Unlock()
			t.Fatalf("no shared veneer reserved at start")
		}
		clear(r.m) // (given up, as when the area was full)
		r.mu.Unlock()
		mm, at := diskProgram(h, 41, n)
		if d := h.p.texts.disk; d.hits.Load() != 0 || d.refused[refVeneer].Load() != 1 {
			t.Errorf("%d hits, %d refused for a veneer", d.hits.Load(), d.refused[refVeneer].Load())
		}
		runPiece(t, h, mm, at[0], 41)
	})
}

// TestDiskGeneration: the generation follows what the in-memory cache takes as
// constant, and a folder of another generation is emptied (not the key).
func TestDiskGeneration(t *testing.T) {
	h := newHarness(t)
	if _, ok := h.p.generation(); !ok {
		t.Fatalf("no generation: this binary has no Go build ID")
	}
	gen := func() [32]byte {
		g, _ := h.p.generation()
		return g
	}
	base := gen()
	t.Setenv("WINSTUB_TEXTCACHE_DISK_MB", "7") // (the cache's own variables do not describe a patch)
	t.Setenv("WINSTUB_TEXTCACHE_DIR", "x")
	if gen() != base {
		t.Errorf("the generation follows the cache's own variables")
	}
	t.Setenv("GVISOR_DISKTEST", "1")
	if gen() == base {
		t.Errorf("the generation ignores a GVISOR_ variable")
	}
	base = gen()
	t.Setenv("WINSTUB_DISKTEST", "1")
	if gen() == base {
		t.Errorf("the generation ignores a WINSTUB_ variable")
	}
	base = gen()
	h.p.ntSet++ // (per boot: the stubs read them from their thread pages, no patch holds them)
	if gen() != base {
		t.Errorf("the generation changes with the ntdll addresses: a reboot would empty the cache")
	}
	h.p.ntSet--
	if len(cpuFlags()) < 5 || !slices.IsSorted(cpuFlags()) {
		t.Errorf("cpu flags: %v", cpuFlags())
	}

	dir := diskDir(t)
	storeProgram(t, dir, 41, 3)
	t.Setenv("WINSTUB_TEXTCACHE_DIR", "")
	h2 := newHarness(t)
	g2 := sha256.Sum256([]byte("another build"))
	d, err := openDiskCache(h2.p, dir, g2)
	if err != nil {
		t.Fatal(err)
	}
	defer d.close()
	if d.refused[refGen].Load() != 1 || len(d.idx) != 0 {
		t.Errorf("a folder of another generation: %d refused, %d entries", d.refused[refGen].Load(), len(d.idx))
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if segName.MatchString(e.Name()) {
			t.Errorf("%s was not removed", e.Name())
		}
	}
	if _, err := os.Stat(filepath.Join(dir, diskKeyFile)); err != nil {
		t.Errorf("the key was removed: %v", err)
	}
}

// TestDiskSerialNonce: two starts never give the same history to different bytes,
// even at the same counter.
func TestDiskSerialNonce(t *testing.T) {
	t.Setenv("WINSTUB_TEXTCACHE_DIR", "")
	text := func(b byte) []byte {
		x := bytes.Repeat([]byte{0x90}, pageSz)
		copy(x, []byte{0xb8, b, 0, 0, 0, 0x0f, 0x05})
		return x
	}
	var hist [2][32]byte
	var nonce, ctr [2]uint64
	for i := range hist {
		h := newHarness(t)
		mm := h.newMM()
		h.mapAt(mm, textBase, h.pages(text(byte(i)), 1), rx)
		as := mm.as.(*addressSpace)
		as.mu.Lock()
		hist[i] = as.hist
		as.mu.Unlock()
		h.p.texts.mu.Lock()
		nonce[i], ctr[i] = h.p.texts.nonce, h.p.texts.ctr
		h.p.texts.mu.Unlock()
	}
	if ctr[0] != 1 || ctr[1] != 1 {
		t.Fatalf("counters %v, want 1 and 1", ctr)
	}
	if nonce[0] == nonce[1] || hist[0] == hist[1] {
		t.Errorf("nonces %#x %#x, histories %x %x: they must differ", nonce[0], nonce[1], hist[0][:4], hist[1][:4])
	}
}

// TestDiskSharedVeneerReservation: the slots of the entries are reserved before the
// first allocation; an entry whose slot conflicts (with another, or with the area) is
// dropped, the one used more recently winning.
func TestDiskSharedVeneerReservation(t *testing.T) {
	h := newHarness(t)
	d := &diskCache{p: h.p}
	slot := func(addr, va, vlen uint64) veneerSlot {
		return veneerSlot{veneerKey{addr: addr, hash: sha256.Sum256([]byte{byte(addr)})}, va, vlen}
	}
	vs := uint64(stubasm.VeneersShared)
	slots := []veneerSlot{
		slot(1, vs+0x100, 0x40),
		slot(2, vs+0x120, 0x40), // overlaps 1
		slot(3, vs+0x200, 0x40),
		slot(1, vs+0x400, 0x40), // the veneer of 1 elsewhere
		slot(4, 0x10, 0x10),     // outside the area
	}
	entry := func(last int64, ids ...uint32) *diskRef { return &diskRef{last: last, slots: ids} }
	a, b, c, dd, e, f := entry(100, 0), entry(50, 1), entry(10, 2), entry(40, 3), entry(30, 4), entry(5, 0, 2)
	got := d.reserveSlots([]*diskRef{f, e, dd, c, b, a}, slots)
	if want := []*diskRef{a, c, f}; !slices.Equal(got, want) {
		t.Fatalf("%d entries kept, want a, c and f (%d)", len(got), len(want))
	}
	r := &h.p.veneers
	win := func(addr uint64) []byte { return []byte{byte(addr)} }
	if v := r.find(1, win(1), vs+0x100, 0x40); v == nil {
		t.Errorf("the slot of entry a is not reserved")
	}
	if v := r.find(3, win(3), vs+0x200, 0x40); v == nil {
		t.Errorf("the slot of entry c is not reserved")
	}
	if v := r.find(2, win(2), vs+0x120, 0x40); v != nil {
		t.Errorf("the slot that overlaps another is reserved")
	}
	if v := r.find(1, win(1), vs+0x400, 0x40); v != nil {
		t.Errorf("the veneer of site 1 is reserved at two places")
	}
	// New veneers go around them.
	for i := 0; i < 50; i++ {
		r.mu.Lock()
		va := r.alloc(0x40)
		r.mu.Unlock()
		if va == 0 {
			t.Fatalf("no room for a veneer")
		}
		for _, x := range []uint64{vs + 0x100, vs + 0x200} {
			if va < x+0x40 && x < va+0x40 {
				t.Fatalf("a new veneer at %#x lies on the reserved slot at %#x", va, x)
			}
		}
	}
	// The registry is in use now: a second reservation is refused (never over a live one).
	if d2 := (&diskCache{p: h.p}); len(d2.reserveSlots([]*diskRef{entry(1, 0)}, slots)) != 0 || !d2.off.Load() {
		t.Errorf("a reservation in a used registry was not refused")
	}
}

// TestDiskBound: past the size bound whole segments are dropped at start, the one
// unused the longest first.
func TestDiskBound(t *testing.T) {
	dir := diskDir(t)
	const n = 16 // (64 KiB of text section each)
	storeProgram(t, dir, 1, n)
	storeProgram(t, dir, 100, n)
	count := func() (names []string) {
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			if segName.MatchString(e.Name()) {
				names = append(names, e.Name())
			}
		}
		return
	}
	if got := count(); !slices.Equal(got, []string{"seg-00001.bin", "seg-00002.bin"}) {
		t.Fatalf("segments %v, want two", got)
	}
	t.Setenv("WINSTUB_TEXTCACHE_DISK_MB", "2")
	h := diskHarness(t, dir)
	if got := count(); !slices.Equal(got, []string{"seg-00002.bin"}) {
		t.Fatalf("after the bound: segments %v, want the later one only", got)
	}
	d := h.p.texts.disk
	// The kept segment first: program 1 stores its entries, which make the run-time
	// eviction drop a segment that is not in use (this one, if it were looked up later).
	diskProgram(h, 100, n)
	if d.hits.Load() != n {
		t.Errorf("%d hits in the kept segment, want %d", d.hits.Load(), n)
	}
	diskProgram(h, 1, n)
	if d.hits.Load() != n {
		t.Errorf("%d hits in the dropped segment", d.hits.Load()-n)
	}
}

// TestDiskHostFolder: a cache inside a host folder the engine mounts is off, whether
// the folder is known before the cache opens or after.
func TestDiskHostFolder(t *testing.T) {
	t.Run("known before", func(t *testing.T) {
		parent := t.TempDir()
		resetHostFolders(t)
		NoteHostFolder(parent, 0)
		t.Setenv("WINSTUB_TEXTCACHE_DIR", filepath.Join(parent, "cache"))
		h := newHarness(t)
		if h.p.texts.disk != nil {
			t.Errorf("the cache opened inside a host folder")
		}
	})
	t.Run("learned after", func(t *testing.T) {
		parent := t.TempDir()
		h := diskHarness(t, filepath.Join(parent, "cache"))
		d := h.p.texts.disk
		if d == nil {
			t.Fatalf("the text cache on disk is off")
		}
		NoteHostFolder(filepath.Join(parent, "elsewhere"), 256<<20)
		if d.off.Load() {
			t.Errorf("a folder beside the cache turned it off")
		}
		if got := hostReserve(); got != 256<<20 {
			t.Errorf("space reserve %d, want 256 MiB", got)
		}
		NoteHostFolder(strings.ToUpper(parent), 0)
		if !d.off.Load() {
			t.Fatalf("a host folder around the cache did not turn it off")
		}
		diskProgram(h, 41, 2)
		d.flush(10 * time.Second)
		if d.writes.Load() != 0 {
			t.Errorf("%d entries written to a cache that is off", d.writes.Load())
		}
	})
}

// TestDiskNoKey: a key that cannot be read leaves the cache off, never unkeyed.
func TestDiskNoKey(t *testing.T) {
	dir := diskDir(t)
	if err := makeDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, diskKeyFile), []byte("not a DPAPI blob"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := diskHarness(t, dir)
	if h.p.texts.disk != nil {
		t.Errorf("the cache opened without a key")
	}
	mm, at := diskProgram(h, 41, 1)
	runPiece(t, h, mm, at[0], 41)
}

// TestDiskFolderACL: the folder is made with the user and SYSTEM only; an existing one
// that grants anyone else access is refused.
func TestDiskFolderACL(t *testing.T) {
	dir := diskDir(t)
	if err := makeDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := checkDirACL(dir); err != nil {
		t.Errorf("a folder made by makeDir: %v", err)
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if c, _, _ := sd.Control(); c&windows.SE_DACL_PROTECTED == 0 {
		t.Errorf("the DACL inherits from the parent (control %#x)", c)
	}
	if err := makeDir(dir); err != nil {
		t.Errorf("makeDir of a good existing folder: %v", err)
	}

	open := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	sd2, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;WD)") // (Everyone)
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd2.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(open, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Skipf("cannot set a DACL here: %v", err)
	}
	if err := makeDir(open); err == nil {
		t.Errorf("a folder open to everyone was accepted")
	}
}

// TestDiskStopsBelowReserve: no write while the volume's free space is below the
// reserve (here: more than the volume has).
func TestDiskStopsBelowReserve(t *testing.T) {
	old := diskMinFree
	diskMinFree = 1 << 60
	t.Cleanup(func() { diskMinFree = old })
	h := diskHarness(t, diskDir(t))
	d := h.p.texts.disk
	mm, at := diskProgram(h, 41, 2)
	d.flush(10 * time.Second)
	if d.writes.Load() != 0 || d.drops.Load() != 2 {
		t.Errorf("%d written, %d dropped; want 0 and 2", d.writes.Load(), d.drops.Load())
	}
	runPiece(t, h, mm, at[0], 41)
}

// TestDiskQueueNeverBlocks: a full queue drops the write (and its pin), it does not wait.
func TestDiskQueueNeverBlocks(t *testing.T) {
	d := &diskCache{q: make(chan diskJob, 1)}
	c := &textCache{}
	mk := func() *textEntry {
		return &textEntry{users: 1, after: &patchSnap{
			siteCache: map[uint64]siteInfo{}, restartAt: map[uint64]uint64{}, ud2Sites: map[uint64]bool{}, tailExact: map[uint64]bool{},
			fsCache: map[fsKey]uint64{}, fsUD2: map[uint64][]byte{}, fsSplit: map[uint64][]byte{}, tails: map[uint64][]byte{},
			heads: map[uint64][]byte{}, textData: map[uint64]textInfo{}, fsWhy: map[uint64]string{}, edges: map[uint64]edge{},
		}}
	}
	e1, e2 := mk(), mk()
	done := make(chan struct{})
	go func() {
		d.offer(c, e1)
		d.offer(c, e2)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("offer blocked on a full queue")
	}
	if d.drops.Load() != 1 || e1.users != 1 || e2.users != 0 {
		t.Errorf("drops %d, users %d and %d; want 1, 1 and 0", d.drops.Load(), e1.users, e2.users)
	}
}

func mkEntry(size int) *textEntry {
	return &textEntry{users: 1, size: size, after: &patchSnap{
		siteCache: map[uint64]siteInfo{}, restartAt: map[uint64]uint64{}, ud2Sites: map[uint64]bool{}, tailExact: map[uint64]bool{},
		fsCache: map[fsKey]uint64{}, fsUD2: map[uint64][]byte{}, fsSplit: map[uint64][]byte{}, tails: map[uint64][]byte{},
		heads: map[uint64][]byte{}, textData: map[uint64]textInfo{}, fsWhy: map[uint64]string{}, edges: map[uint64]edge{},
	}}
}

// TestDiskOversizedEntry: an entry larger than the queue's byte bound is taken when
// nothing else is queued, and dropped (counted) when something is.
func TestDiskOversizedEntry(t *testing.T) {
	old := diskQueueBytes
	diskQueueBytes = 100
	t.Cleanup(func() { diskQueueBytes = old })
	d := &diskCache{q: make(chan diskJob, 8)}
	c := &textCache{}
	e1, e2, e3 := mkEntry(1000), mkEntry(10), mkEntry(1000)
	d.offer(c, e1)
	if len(d.q) != 1 || e1.users != 1 {
		t.Fatalf("an oversized entry with an empty queue: %d queued, users %d", len(d.q), e1.users)
	}
	d.offer(c, e2)
	if len(d.q) != 1 || e2.users != 0 || d.drops.Load() != 1 {
		t.Errorf("an entry behind an oversized one: %d queued, users %d, %d drops", len(d.q), e2.users, d.drops.Load())
	}
	d.offer(c, e3)
	if len(d.q) != 1 || e3.users != 0 || d.drops.Load() != 2 {
		t.Errorf("a second oversized entry: %d queued, users %d, %d drops", len(d.q), e3.users, d.drops.Load())
	}
	d.queued.Add(-1000) // (the writer is done with e1)
	<-d.q
	e3.users = 1
	d.offer(c, e3)
	if len(d.q) != 1 || e3.users != 1 {
		t.Errorf("an oversized entry with the queue empty again: %d queued, users %d", len(d.q), e3.users)
	}
}

// bigProgram maps n pieces of 1 MiB (a section of 1 MiB each, so a record is over the
// size that the MAC digests in chunks).
func bigProgram(h *harness, n int) (*testMM, []uint64) {
	mm := h.newMM()
	var at []uint64
	for i := 0; i < n; i++ {
		lo := 0x1000_0000 + uint64(i)*0x200000
		h.mapAt(mm, lo, h.pages(bigBytes(i+1, -1), bigSize/pageSz), rx)
		at = append(at, lo)
	}
	return mm, at
}

func readBig(t *testing.T, mm *testMM, at []uint64) [][]byte {
	t.Helper()
	var out [][]byte
	for _, lo := range at {
		b, ok := mm.as.(*addressSpace).readStub(lo, bigSize)
		if !ok {
			t.Fatalf("cannot read %#x", lo)
		}
		out = append(out, b)
	}
	return out
}

func storeBig(t *testing.T, dir string, n int) [][]byte {
	t.Helper()
	h := diskHarness(t, dir)
	d := h.p.texts.disk
	if d == nil {
		t.Fatalf("the text cache on disk is off")
	}
	mm, at := bigProgram(h, n)
	d.flush(60 * time.Second)
	if d.writes.Load() != uint64(n) {
		t.Fatalf("%d entries written, want %d (%d dropped)", d.writes.Load(), n, d.drops.Load())
	}
	got := readBig(t, mm, at)
	d.close()
	return got
}

// TestDiskLargeRoundTrip: records with megabytes of section bytes are written and
// loaded in chunks, the sections hold the patched text, and a record made so has the
// layout and the MAC of one made whole.
func TestDiskLargeRoundTrip(t *testing.T) {
	dir := diskDir(t)
	const n = 3
	want := storeBig(t, dir, n)
	h := diskHarness(t, dir)
	d := h.p.texts.disk
	mm, at := bigProgram(h, n)
	if d.hits.Load() != n {
		t.Fatalf("%d disk hits, want %d", d.hits.Load(), n)
	}
	noRefusals(t, d)
	for i, b := range readBig(t, mm, at) {
		if !bytes.Equal(b, want[i]) {
			t.Errorf("piece %d differs after the round trip", i)
		}
	}
	b, err := os.ReadFile(filepath.Join(dir, "seg-00001.bin"))
	if err != nil {
		t.Fatal(err)
	}
	for off := 0; off < len(b); {
		kl, bl := int(binary.LittleEndian.Uint32(b[off:])), int(binary.LittleEndian.Uint32(b[off+4:]))
		end := off + 8 + kl + bl + 32
		rk, body, mac := b[off+8:off+8+kl], b[off+8+kl:off+8+kl+bl], b[end-32:end]
		if bl < textChunk {
			t.Errorf("a record of %d bytes is not over the chunk size", bl)
		}
		if want := d.entryMAC(rk, body); !bytes.Equal(want[:], mac) {
			t.Errorf("the record at %d does not have the MAC of a record made whole", off)
		}
		off = end
	}
}

var pGetProcessHandleCount = k32.NewProc("GetProcessHandleCount")

func handleCount() uint32 {
	var n uint32
	cur, _ := windows.GetCurrentProcess()
	pGetProcessHandleCount.Call(uintptr(cur), uintptr(unsafe.Pointer(&n)))
	return n
}

// TestDiskTamperedEnd: one byte changed at the very end of a large record (the last
// bytes of its last section) is found only by the MAC over the whole record; the
// entry is refused, none is inserted and the sections made while reading are released.
func TestDiskTamperedEnd(t *testing.T) {
	dir := diskDir(t)
	const n = 3
	storeBig(t, dir, n)
	path := filepath.Join(dir, "seg-00001.bin")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	end := 8 + int(binary.LittleEndian.Uint32(b)) + int(binary.LittleEndian.Uint32(b[4:])) + 32
	b[end-33] ^= 0x01 // (the last byte of the body)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	h := diskHarness(t, dir)
	d := h.p.texts.disk
	var ref *diskRef
	for _, rs := range d.idx {
		for _, r := range rs {
			if r.seg == 1 && r.off == 0 {
				ref = r
			}
		}
	}
	if ref == nil || ref.secs == 0 {
		t.Fatalf("the first record is not in the index with its section size")
	}
	before := handleCount()
	const tries = 20
	for i := 0; i < tries; i++ {
		if e, why := d.load(ref, encodeKey(ref.key)); e != nil || why != refMAC {
			t.Fatalf("a record changed in its last byte: %v, %v; want a MAC refusal", e, why)
		}
	}
	if grew := int(handleCount()) - int(before); grew > tries/2 {
		t.Errorf("%d handles more after %d refused loads: the sections were not released", grew, tries)
	}
	bigProgram(h, n)
	if d.hits.Load() != 0 || d.refused[refMAC].Load() != 1 {
		t.Errorf("%d hits, %d refused by MAC", d.hits.Load(), d.refused[refMAC].Load())
	}
	h.p.texts.mu.Lock()
	for _, es := range h.p.texts.m {
		for _, e := range es {
			if e.fromDisk {
				t.Errorf("an entry from the disk was inserted")
			}
		}
	}
	h.p.texts.mu.Unlock()
}

// TestDiskEvictsAtRunTime: a folder near its bound takes a new entry by dropping the
// segment unused the longest; its entries miss afterwards, also after a restart (the
// drops are logged in the index).
func TestDiskEvictsAtRunTime(t *testing.T) {
	dir := diskDir(t)
	const n = 16
	storeProgram(t, dir, 1, n)
	storeProgram(t, dir, 100, n)
	size := func(name string) int64 {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return fi.Size()
	}
	s1, s2 := size("seg-00001.bin"), size("seg-00002.bin")
	mb := (s1 + s2 + 1<<20 - 1) >> 20
	if mb<<20 >= s1+s2+s1 {
		t.Skipf("segments of %d and %d bytes: no whole-MB bound fits two and not three", s1, s2)
	}
	t.Setenv("WINSTUB_TEXTCACHE_DISK_MB", fmt.Sprint(mb))
	h := diskHarness(t, dir)
	d := h.p.texts.disk
	diskProgram(h, 200, n)
	d.flush(30 * time.Second)
	if d.writes.Load() != n || d.drops.Load() != 0 {
		t.Fatalf("%d written, %d dropped; want %d and 0", d.writes.Load(), d.drops.Load(), n)
	}
	if _, err := os.Stat(filepath.Join(dir, "seg-00001.bin")); err == nil {
		t.Errorf("the segment unused the longest was not removed")
	}
	// (Looking program 1 up would patch and store it again, which is a new write.)
	evicted := func(d *diskCache) bool {
		for _, rs := range d.idx {
			for _, r := range rs {
				if r.seg == 1 {
					return false
				}
			}
		}
		return true
	}
	if !evicted(d) {
		t.Errorf("entries of the evicted segment are still in the index")
	}
	diskProgram(h, 100, n)
	if d.hits.Load() != n {
		t.Errorf("%d hits in the kept segment, want %d", d.hits.Load(), n)
	}
	d.close()

	h2 := diskHarness(t, dir)
	d2 := h2.p.texts.disk
	if !evicted(d2) {
		t.Errorf("after a restart: an evicted segment came back in the index")
	}
	diskProgram(h2, 100, n)
	diskProgram(h2, 200, n)
	if d2.hits.Load() != 2*n {
		t.Errorf("after a restart: %d hits, want %d", d2.hits.Load(), 2*n)
	}
	diskProgram(h2, 1, n)
	if d2.hits.Load() != 2*n || d2.refused[refRead].Load() != 0 {
		t.Errorf("after a restart: %d hits, %d unreadable (an evicted segment came back)", d2.hits.Load(), d2.refused[refRead].Load())
	}
}
