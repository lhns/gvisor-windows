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
	"math/rand"
	"reflect"
	"runtime"
	"slices"
	"testing"
)

// The portable tests of the code/data rule: looksLikeData and dataAround (dataheur.go) on
// buffers built here. (elfdata's own tests are in pkg/sentry/mm/elfdata.)

// looksLikeData reports whether the bytes around the site [siteOff,siteEnd) look
// like a data table (OpenSSL's P-256 table in .text) rather than code: at least 2
// bad instructions (badInsn) in the decoded 128 bytes before it and 2 in those
// after it. The neighbourhood is clipped to [lo,hi), the range of code no FDE
// covers that holds the site, and to the buffer. Real code has none on at least one
// side (measured over every uncovered syscall of musl's and Debian's libc: 506 sites),
// random bytes have 2 on both sides at 99.7% of the offsets. A side with fewer
// instructions has fewer bad ones and the site counts as code: wrongly patching a
// table byte is the risk the test is there to avoid, but unpatched real code dies on
// the tripwire. (dataAround judges a side that is short only because the range goes
// on in another piece.)
func looksLikeData(code []byte, lo, hi, siteOff, siteEnd int) bool {
	return dataAround(code, lo, hi, siteOff, siteEnd, false, false, false)
}

// randTable returns n random bytes of the table of seed, without the bytes that
// could make a syscall or an %fs prefix by accident (0x0f, 0x64), so that a test
// knows every site in it.
func randTable(seed int64, n int) []byte {
	b := make([]byte, n)
	rand.New(rand.NewSource(seed)).Read(b)
	for i, c := range b {
		switch c {
		case 0x0f:
			b[i] = 0x0e
		case 0x64:
			b[i] = 0x65
		}
	}
	return b
}

// tableEmbed is a byte string put at off in a table, with the site (syscall or %fs
// instruction) at [site,site+n) of it.
type tableEmbed struct {
	off     int
	b       []byte
	site, n int
}

var (
	embMovSyscall = []byte{0xb8, 0x3c, 0, 0, 0, 0x0f, 0x05}
	embFSLoad     = []byte{0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0}
	embFSShort    = []byte{0x64, 0x8b, 0x00}
	embSyscall    = []byte{0x0f, 0x05}
)

// makeTable returns the random table of the first seed whose bytes with the
// embeds look like data around every embedded site (looksLikeData over the whole
// table) and that accept (if not nil) takes, so that a test of the platform is
// about the platform: a test passes accept to see that the decoder finds the sites.
func makeTable(t testing.TB, size int, embeds []tableEmbed, accept func(tab []byte) bool) []byte {
	t.Helper()
	for seed := int64(1); seed < 2000; seed++ {
		b := randTable(seed, size)
		for _, e := range embeds {
			copy(b[e.off:], e.b)
		}
		ok := true
		for _, e := range embeds {
			if !looksLikeData(b, 0, len(b), e.off+e.site, e.off+e.site+e.n) {
				ok = false
				break
			}
		}
		if ok && (accept == nil || accept(b)) {
			return b
		}
	}
	t.Fatal("no random table looks like data around the embedded sites")
	return nil
}

// TestLooksLikeData: code is not data (real stubs, a syscall after the end of a
// function, the border of the range), random bytes around the patterns of a
// syscall and %fs instructions are.
func TestLooksLikeData(t *testing.T) {
	// musl's __syscall6 and friends: moves of the arguments, a syscall, a return.
	stub := []byte{
		0x48, 0x89, 0xf8, // mov %rdi,%rax
		0x48, 0x89, 0xf7, // mov %rsi,%rdi
		0x48, 0x89, 0xd6, // mov %rdx,%rsi
		0x48, 0x89, 0xca, // mov %rcx,%rdx
		0x4d, 0x89, 0xc2, // mov %r8,%r10
		0x4d, 0x89, 0xc8, // mov %r9,%r8
		0x4c, 0x8b, 0x4c, 0x24, 0x08, // mov 8(%rsp),%r9
		0x0f, 0x05, // syscall
		0xc3, // ret
	}
	var code []byte
	for i := 0; i < 20; i++ {
		code = append(code, stub...)
		code = append(code, 0x90, 0x90, 0xcc, 0xcc) // padding
	}
	for i := 0; i < len(code)-1; i++ {
		if code[i] == 0x0f && code[i+1] == 0x05 {
			if looksLikeData(code, 0, len(code), i, i+2) {
				t.Errorf("syscall of the stub at %#x looks like data", i)
			}
		}
	}
	// glibc's clone3 child: `mov $435,%eax; syscall` after the end of a function,
	// in a range that begins at the mov, with the data of a table after the next one.
	tab := randTable(7, 400)
	rng := append([]byte{0xb8, 0xb3, 0x01, 0, 0, 0x0f, 0x05, 0xc3}, tab...)
	buf := append(bytes.Repeat([]byte{0x90}, 64), rng...)
	if looksLikeData(buf, 64, len(buf), 64+5, 64+7) {
		t.Error("the syscall at the start of the range looks like data")
	}
	// ChaCha20's constants in Alpine's libcrypto: zero words, then ASCII text with a
	// byte sequence that decodes as an %fs instruction (and %dh,%fs:(%rbx)), no
	// instruction that is invalid; the zero words alone make it data.
	var cc []byte
	for i := 0; i < 40; i++ {
		cc = append(cc, 0x10, 0, 0, 0)
	}
	site := len(cc) + 5 // the 'd' of "expand"
	cc = append(cc, "expand 32-byte k\x00ChaCha20 for x86_64, CRYPTOGAMS by <appro@openssl.org>\x00"...)
	cc = append(cc, bytes.Repeat([]byte{0x66, 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0}, 12)...)
	if !looksLikeData(cc, 0, len(cc), site, site+3) {
		t.Error("ChaCha20's constants do not look like data")
	}
	// Random bytes around the sites: data. (99.7% of the offsets for the first
	// 150 KB of OpenSSL's P-256 table in the measurements with capstone; this
	// decoder must come close.)
	for _, e := range []struct {
		name string
		b    []byte
		site int
		n    int
	}{
		{"mov;syscall", embMovSyscall, 5, 2},
		{"syscall", embSyscall, 0, 2},
		{"%fs load", embFSLoad, 0, len(embFSLoad)},
		{"%fs short", embFSShort, 0, len(embFSShort)},
	} {
		data, total := 0, 400
		for seed := int64(0); seed < int64(total); seed++ {
			b := randTable(seed, 1024)
			copy(b[512:], e.b)
			if looksLikeData(b, 0, len(b), 512+e.site, 512+e.site+e.n) {
				data++
			}
		}
		t.Logf("LOOKSLIKEDATA %s: %d of %d random tables look like data", e.name, data, total)
		if data*100 < total*90 {
			t.Errorf("%s: only %d of %d random tables look like data", e.name, data, total)
		}
	}
	// A table with sites near the border of its range: the missing side has no
	// bad instruction, so the site counts as code (patched; see looksLikeData).
	b := makeTable(t, 1024, []tableEmbed{{512, embMovSyscall, 5, 2}}, nil)
	if !looksLikeData(b, 0, len(b), 517, 519) {
		t.Fatal("the table does not look like data")
	}
	if looksLikeData(b, 517, len(b), 517, 519) || looksLikeData(b, 0, 519, 517, 519) {
		t.Error("a site at the border of its range looks like data")
	}
	if looksLikeData(b, 512, 530, 517, 519) {
		t.Error("a site in a range of 18 bytes looks like data")
	}
	if looksLikeData(b, 0, len(b), 600, 600) || looksLikeData(b, 100, 50, 60, 70) || looksLikeData(b, -5, 5000, -1, 3) {
		t.Error("an empty site or range looks like data")
	}
}

// lowWithBad returns the lowest-reaching lo in (site-dataWindow, site] with exactly k
// bad instructions in [lo,site), or -1.
func lowWithBad(b []byte, site, k int) int {
	for lo := site; lo > site-dataWindow; lo-- {
		if badBefore(b, lo, site) == k {
			return lo
		}
	}
	return -1
}

// highWithBad returns a hi in [end, end+dataWindow) with exactly k bad instructions
// in [end,hi), or -1.
func highWithBad(b []byte, end, k int) int {
	for hi := end; hi < end+dataWindow; hi++ {
		if badBefore(b, end, hi) == k {
			return hi
		}
	}
	return -1
}

// TestDataAround: a side of the range that is cut (the range goes on in the next
// piece) and shorter than the window needs 1 bad instruction for a syscall and none
// for an %fs instruction; a full side needs 2; with both sides cut and short there is
// no evidence.
func TestDataAround(t *testing.T) {
	const sys, fs = 517, 700 // embedded: mov $60,%eax; syscall (the syscall at 517), and an %fs load
	b := makeTable(t, 1024, []tableEmbed{{512, embMovSyscall, 5, 2}, {fs, embFSLoad, 0, len(embFSLoad)}}, func(tab []byte) bool {
		for _, s := range []struct{ off, n int }{{sys, 2}, {fs, len(embFSLoad)}} {
			for k := 0; k <= 1; k++ {
				if lowWithBad(tab, s.off, k) < 0 || highWithBad(tab, s.off+s.n, k) < 0 {
					return false
				}
			}
		}
		return true
	})
	for _, s := range []struct {
		name    string
		off, n  int
		fs      bool
		cutNeed int // bad instructions a short cut side needs
	}{{"syscall", sys, 2, false, 1}, {"%fs", fs, len(embFSLoad), true, 0}} {
		end := s.off + s.n
		if !dataAround(b, 0, len(b), s.off, end, false, false, s.fs) {
			t.Fatalf("%s: the table does not look like data", s.name)
		}
		// Sides that are cut but long are full sides.
		if !dataAround(b, 0, len(b), s.off, end, true, true, s.fs) {
			t.Errorf("%s: cut sides of 128 bytes or more are not full sides", s.name)
		}
		for k := 0; k <= 1; k++ {
			lo, hi := lowWithBad(b, s.off, k), highWithBad(b, end, k)
			want := k >= s.cutNeed
			if got := dataAround(b, lo, len(b), s.off, end, true, false, s.fs); got != want {
				t.Errorf("%s: cut low side with %d bad: %v, want %v", s.name, k, got, want)
			}
			if got := dataAround(b, 0, hi, s.off, end, false, true, s.fs); got != want {
				t.Errorf("%s: cut high side with %d bad: %v, want %v", s.name, k, got, want)
			}
			// The same sides, not cut: the range really is short there.
			if dataAround(b, lo, len(b), s.off, end, false, false, s.fs) {
				t.Errorf("%s: a range with %d bad on its short low side is data", s.name, k)
			}
			if dataAround(b, 0, hi, s.off, end, false, false, s.fs) {
				t.Errorf("%s: a range with %d bad on its short high side is data", s.name, k)
			}
			// The other side keeps its threshold of 2.
			if dataAround(b, lo, hi, s.off, end, true, false, s.fs) {
				t.Errorf("%s: a short cut low side with %d bad and a short full high side is data", s.name, k)
			}
			if dataAround(b, lo, hi, s.off, end, true, true, s.fs) {
				t.Errorf("%s: both sides cut and short (%d bad) is data", s.name, k)
			}
		}
	}
}

// swallowCode is code whose decoder goes wrong at 16: `movabs $imm64,%rax` (48 b8)
// takes the 8 bytes after it, which are `mov $39,%eax; syscall; ret` that start a
// function at 18 (a range no FDE covers ends there).
func swallowCode() []byte {
	code := bytes.Repeat([]byte{0x90}, 16)
	code = append(code, 0x48, 0xb8)
	code = append(code, 0xb8, 39, 0, 0, 0, 0x0f, 0x05, 0xc3)
	return append(code, bytes.Repeat([]byte{0x90}, 16)...)
}

func siteOffs(r *scanResult) (offs []int) {
	for _, s := range r.sites {
		offs = append(offs, s.off)
	}
	return offs
}

// TestScanStops: an instruction that runs over a forced boundary is dropped and the
// decoder resumes at the boundary; a boundary at an instruction start changes nothing.
func TestScanStops(t *testing.T) {
	code := swallowCode()
	if got := siteOffs(scanText(code, 0, true, nil)); len(got) != 0 {
		t.Fatalf("without stops the movabs does not swallow the syscall: sites %v", got)
	}
	r := scanText(code, 0, true, []int{18})
	if got := siteOffs(r); !reflect.DeepEqual(got, []int{23}) {
		t.Fatalf("with a stop at 18: sites %v, want [23]", got)
	}
	if s := r.sites[0]; s.s < 1 || s.win[s.s-1].off != 18 || s.win[s.s-1].n != 5 {
		t.Errorf("the mov before the syscall is not in its window: %+v", s)
	}
	for _, stops := range [][]int{{16}, {26}, {0, 16, 26, 1000}} {
		if got := siteOffs(scanText(code, 0, true, stops)); len(got) != 0 {
			t.Errorf("stops %v: sites %v, want none (they are instruction starts or out of range)", stops, got)
		}
	}
	// The 16 nops, then the instruction at 18 (the movabs is dropped).
	if got := decodeRange(code, 0, len(code), 0, nil, []int{18}); len(got) < 17 || got[15].off != 15 || got[16].off != 18 {
		t.Errorf("decodeRange with a stop at 18: %+v", got)
	}
}

// TestScanStopsChunks: the sweep in chunks (with heads that miss their join and with
// long ones) finds what the serial sweep finds with the same stops, with stops in the
// heads of chunks and in the stretches the join decodes.
func TestScanStopsChunks(t *testing.T) {
	defer func(c, h, p int) { scanMinChunk, scanHead = c, h; runtime.GOMAXPROCS(p) }(scanMinChunk, scanHead, runtime.GOMAXPROCS(0))
	const n = 96 << 10
	code := randTable(5, n)
	for o := 100; o+150+len(embSyscall) <= n; o += 211 {
		copy(code[o:], embMovSyscall)
		copy(code[o+97:], embFSLoad)
		copy(code[o+150:], embSyscall)
	}
	rnd := rand.New(rand.NewSource(9))
	var stops []int
	for o := 0; o < n; o += 20 + rnd.Intn(400) {
		stops = append(stops, o)
	}
	// Stops right behind the borders of the chunks of the 4 KiB configurations.
	for o := 4 << 10; o < n; o += 4 << 10 {
		stops = append(stops, o+1, o+2, o+5, o+13)
	}
	slices.Sort(stops)
	stops = slices.Compact(stops)
	for _, from := range []int{0, 1} {
		runtime.GOMAXPROCS(1)
		want := scanText(code, from, true, stops)
		if len(want.sites) < 100 {
			t.Fatalf("only %d sites", len(want.sites))
		}
		for _, c := range []struct {
			name string
			h    int
		}{{"many chunks", 64}, {"short heads", 3}} {
			runtime.GOMAXPROCS(8)
			scanMinChunk, scanHead = 4<<10, c.h
			if d := sameScan(want, scanText(code, from, true, stops)); d != "" {
				t.Fatalf("from %d, %s: %s", from, c.name, d)
			}
		}
		scanMinChunk, scanHead = 128<<10, 64
	}
}

func FuzzLooksLikeData(f *testing.F) {
	f.Add(randTable(1, 600), 0, 600, 300, 302)
	f.Add(bytes.Repeat([]byte{0x90}, 300), 10, 200, 100, 102)
	f.Add([]byte{0x0f, 0x05}, 0, 2, 0, 2)
	f.Add([]byte{}, 0, 0, 0, 0)
	f.Fuzz(func(t *testing.T, code []byte, lo, hi, a, b int) {
		looksLikeData(code, lo, hi, a, b)
	})
}
