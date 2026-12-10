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
	"math/rand"
	"reflect"
	"runtime"
	"slices"
	"testing"

	"gvisor.dev/gvisor/pkg/sentry/mm/elfdata"
)

// The portable tests of the code/data rule: looksLikeData (dataheur.go) and elfdata's
// FSUnsure on ELF files built here.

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
	if got := decodeRange(code, 0, len(code), nil, []int{18}); len(got) < 17 || got[15].off != 15 || got[16].off != 18 {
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

// ---- elfdata.FSUnsure on built files ---------------------------------------------

// ehCIE describes a CIE of a test file: version, augmentation string, and the
// encoding of the FDE pointers (the 'R' augmentation).
type ehCIE struct {
	ver byte
	aug string
	enc byte
}

// ehFDE is an FDE: its CIE (index) and the code it covers (file offset, length).
type ehFDE struct {
	cie       int
	off, size uint64
}

type ehSpec struct {
	cies     []ehCIE
	fdes     []ehFDE // in the order of the file; the table is sorted
	textSize int     // of .text at 0x1000 (0: 0x1000)
	two      bool    // the code is in two PT_LOAD segments, the second at another address
	fill     byte    // the byte of .text (0: 0x48)
	patch    func(text []byte)
}

// ehLay is where the parts of a built file are.
type ehLay struct {
	ehOff, hdrOff, tableOff, namesOff, shOff int
}

const (
	ehTextOff  = 0x1000
	ehBase     = 0x400000
	ehFrameLen = 0x800
)

// buildEH builds an x86-64 ELF file with .text at 0x1000, .eh_frame after it and
// .eh_frame_hdr after that (with PT_GNU_EH_FRAME), described by sp; mod changes the
// bytes.
func buildEH(sp ehSpec, mod func(b []byte, lay ehLay)) []byte {
	b, _ := buildEHL(sp, mod)
	return b
}

func buildEHL(sp ehSpec, mod func(b []byte, lay ehLay)) ([]byte, ehLay) {
	le := binary.LittleEndian
	T := sp.textSize
	if T == 0 {
		T = 0x1000
	}
	split := ehTextOff + T/2
	vaB := ehBase + split + 0x10000
	va := func(off int) int64 {
		if sp.two && off >= split {
			return int64(vaB + off - split)
		}
		return int64(ehBase + off)
	}
	lay := ehLay{ehOff: ehTextOff + T}
	lay.hdrOff = lay.ehOff + ehFrameLen
	lay.tableOff = lay.hdrOff + 12
	hdrEnd := lay.tableOff + 8*len(sp.fdes)
	names := "\x00.text\x00.eh_frame\x00.eh_frame_hdr\x00.shstrtab\x00"
	namesOff := hdrEnd
	lay.namesOff = namesOff
	lay.shOff = (namesOff + len(names) + 15) &^ 15
	b := make([]byte, lay.shOff+5*64)
	fill := sp.fill
	if fill == 0 {
		fill = 0x48
	}
	for i := ehTextOff; i < ehTextOff+T; i++ {
		b[i] = fill
	}
	if sp.patch != nil {
		sp.patch(b[ehTextOff : ehTextOff+T])
	}
	copy(b, "\x7fELF\x02\x01\x01")
	le.PutUint16(b[16:], 3)
	le.PutUint16(b[18:], 62)
	le.PutUint64(b[24:], uint64(va(ehTextOff)))
	le.PutUint64(b[32:], 64)
	le.PutUint64(b[40:], uint64(lay.shOff))
	le.PutUint16(b[54:], 56)
	nph := 2
	if sp.two {
		nph = 3
	}
	le.PutUint16(b[56:], uint16(nph))
	le.PutUint16(b[58:], 64)
	le.PutUint16(b[60:], 5)
	le.PutUint16(b[62:], 4)
	ph := func(i int, typ, flags uint32, off, vaddr, sz uint64) {
		p := b[64+56*i:]
		le.PutUint32(p, typ)
		le.PutUint32(p[4:], flags)
		le.PutUint64(p[8:], off)
		le.PutUint64(p[16:], vaddr)
		le.PutUint64(p[32:], sz)
		le.PutUint64(p[40:], sz)
	}
	if sp.two {
		ph(0, 1, 5, 0, ehBase, uint64(split))
		ph(1, 1, 5, uint64(split), uint64(vaB), uint64(hdrEnd-split))
		ph(2, 0x6474e550, 4, uint64(lay.hdrOff), uint64(va(lay.hdrOff)), uint64(hdrEnd-lay.hdrOff))
	} else {
		ph(0, 1, 5, 0, ehBase, uint64(hdrEnd))
		ph(1, 0x6474e550, 4, uint64(lay.hdrOff), uint64(va(lay.hdrOff)), uint64(hdrEnd-lay.hdrOff))
	}

	// .eh_frame: the CIEs, then the FDEs.
	put := func(dst []byte, enc byte, v int64) []byte {
		switch enc & 0x0f {
		case 0x03, 0x0b:
			return le.AppendUint32(dst, uint32(v))
		default: // absptr, udata8, sdata8
			return le.AppendUint64(dst, uint64(v))
		}
	}
	var eh []byte
	cieOff := make([]int, len(sp.cies))
	for i, c := range sp.cies {
		cieOff[i] = len(eh)
		body := []byte{c.ver}
		body = append(body, c.aug...)
		body = append(body, 0, 1, 0x78) // code alignment 1, data alignment -8
		body = append(body, 16)         // return register (uleb in version 3: the same byte)
		var ad []byte
		for _, ch := range c.aug[1:] {
			switch ch {
			case 'R':
				ad = append(ad, c.enc)
			case 'P':
				ad = append(ad, 0x1b, 0, 0, 0, 0)
			case 'L':
				ad = append(ad, 0x1b)
			}
		}
		body = append(body, byte(len(ad)))
		body = append(body, ad...)
		n := 4 + len(body)
		for n < 16 || n%4 != 0 {
			body = append(body, 0) // DW_CFA_nop
			n++
		}
		eh = le.AppendUint32(eh, uint32(n))
		eh = le.AppendUint32(eh, 0)
		eh = append(eh, body...)
	}
	fdeOff := make([]int, len(sp.fdes))
	for i, f := range sp.fdes {
		fdeOff[i] = len(eh)
		c := sp.cies[f.cie]
		start := len(eh)
		eh = le.AppendUint32(eh, 0) // length, below
		eh = le.AppendUint32(eh, uint32(start+4-cieOff[f.cie]))
		v := va(int(f.off))
		if c.enc&0x70 == 0x10 {
			v -= int64(va(lay.ehOff) + int64(len(eh)))
		}
		eh = put(eh, c.enc, v)
		eh = put(eh, c.enc, int64(f.size))
		eh = append(eh, 0) // augmentation data length
		for (len(eh)-start)%4 != 0 {
			eh = append(eh, 0)
		}
		le.PutUint32(eh[start:], uint32(len(eh)-start-4))
	}
	copy(b[lay.ehOff:lay.ehOff+ehFrameLen], eh)

	// .eh_frame_hdr: version 1, pcrel sdata4 .eh_frame pointer, udata4 count,
	// datarel sdata4 table sorted by start.
	copy(b[lay.hdrOff:], []byte{1, 0x1b, 3, 0x3b})
	le.PutUint32(b[lay.hdrOff+4:], uint32(int32(va(lay.ehOff)-(va(lay.hdrOff)+4))))
	le.PutUint32(b[lay.hdrOff+8:], uint32(len(sp.fdes)))
	order := make([]int, len(sp.fdes))
	for i := range order {
		order[i] = i
	}
	for i := range order { // (insertion sort by start)
		for j := i; j > 0 && sp.fdes[order[j]].off < sp.fdes[order[j-1]].off; j-- {
			order[j], order[j-1] = order[j-1], order[j]
		}
	}
	for k, i := range order {
		o := lay.tableOff + 8*k
		le.PutUint32(b[o:], uint32(int32(va(int(sp.fdes[i].off))-va(lay.hdrOff))))
		le.PutUint32(b[o+4:], uint32(int32(va(lay.ehOff+fdeOff[i])-va(lay.hdrOff))))
	}

	copy(b[namesOff:], names)
	sh := func(i int, name, typ uint32, flags uint64, off int, sz int) {
		s := b[lay.shOff+64*i:]
		le.PutUint32(s, name)
		le.PutUint32(s[4:], typ)
		le.PutUint64(s[8:], flags)
		if flags&2 != 0 {
			le.PutUint64(s[16:], uint64(va(off)))
		}
		le.PutUint64(s[24:], uint64(off))
		le.PutUint64(s[32:], uint64(sz))
	}
	sh(1, 1, 1, 6, ehTextOff, T)
	sh(2, 7, 1, 2, lay.ehOff, len(eh))
	sh(3, 17, 1, 2, lay.hdrOff, hdrEnd-lay.hdrOff)
	sh(4, 31, 3, 0, namesOff, len(names))
	if mod != nil {
		mod(b, lay)
	}
	return b, lay
}

// TestFSUnsureELF: FSUnsure on files with several CIEs and FDEs, the FDE pointer
// formats, version 3, the P, L, S and B augmentations, two PT_LOADs, gaps of
// padding and short gaps (dropped), and the refusals, which are counted.
func TestFSUnsureELF(t *testing.T) {
	unsure := func(b []byte) []elfdata.Range { return elfdata.FSUnsure(bytes.NewReader(b), int64(len(b))) }
	r := func(lo, hi uint64) elfdata.Range { return elfdata.Range{Start: lo, End: hi} }
	zR := []ehCIE{{1, "zR", 0x1b}}
	basic := []ehFDE{{0, 0x1000, 0xc00}}
	check := func(name string, sp ehSpec, mod func(b []byte, lay ehLay), want []elfdata.Range) {
		t.Helper()
		if got := unsure(buildEH(sp, mod)); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
	check("one function", ehSpec{cies: zR, fdes: basic}, nil, []elfdata.Range{r(0x1c00, 0x2000)})
	check("version 3", ehSpec{cies: []ehCIE{{3, "zR", 0x1b}}, fdes: basic}, nil, []elfdata.Range{r(0x1c00, 0x2000)})
	check("udata4 absptr", ehSpec{cies: []ehCIE{{1, "zR", 0x03}}, fdes: basic}, nil, []elfdata.Range{r(0x1c00, 0x2000)})
	check("sdata4 absptr", ehSpec{cies: []ehCIE{{1, "zR", 0x0b}}, fdes: basic}, nil, []elfdata.Range{r(0x1c00, 0x2000)})
	check("udata8 pcrel", ehSpec{cies: []ehCIE{{1, "zR", 0x14}}, fdes: basic}, nil, []elfdata.Range{r(0x1c00, 0x2000)})
	check("sdata8 pcrel", ehSpec{cies: []ehCIE{{1, "zR", 0x1c}}, fdes: basic}, nil, []elfdata.Range{r(0x1c00, 0x2000)})
	check("two PT_LOADs", ehSpec{cies: zR, fdes: []ehFDE{{0, 0x1000, 0x800}, {0, 0x1800, 0x400}}, two: true}, nil, []elfdata.Range{r(0x1c00, 0x2000)})
	check("a zero-length FDE", ehSpec{cies: zR, fdes: append([]ehFDE{{0, 0x1e00, 0}}, basic...)}, nil, []elfdata.Range{r(0x1c00, 0x2000)})
	// Four CIEs of different kinds (all augmentations, absptr/udata8/sdata8/pcrel),
	// FDEs in reverse order; a gap of 64 bytes and the end of the code.
	multi := ehSpec{
		cies: []ehCIE{{1, "zR", 0x1b}, {3, "zPLR", 0x04}, {1, "zRS", 0x1c}, {3, "zRB", 0x00}},
		fdes: []ehFDE{{3, 0x1a00, 0x200}, {2, 0x1800, 0x200}, {1, 0x1440, 0x3c0}, {0, 0x1000, 0x400}},
	}
	check("several CIEs", multi, nil, []elfdata.Range{r(0x1400, 0x1440), r(0x1c00, 0x2000)})

	// Gaps of padding only and under 16 bytes are dropped, 16 bytes stay.
	nop6 := []byte{0x66, 0x0f, 0x1f, 0x44, 0, 0}
	gaps := ehSpec{
		cies: zR,
		fdes: []ehFDE{{0, 0x1000, 0x400}, {0, 0x1440, 0x3c0}, {0, 0x1808, 0x1f8}, {0, 0x1a40, 0x1c0}},
		patch: func(text []byte) {
			for i := 0x400; i < 0x440; i++ { // 0x1400: int3
				text[i] = 0xcc
			}
			for i := 0xa00; i < 0xa40; i += 6 { // 0x1a00: multi-byte nops
				copy(text[i:min(i+6, 0xa40)], nop6)
			}
			for i := 0xa3c; i < 0xa40; i++ {
				text[i] = 0x90
			}
		},
	}
	check("padding and short gaps", gaps, nil, []elfdata.Range{r(0x1c00, 0x2000)})
	gaps.fdes[2] = ehFDE{0, 0x1810, 0x1f0}
	check("a gap of 16 bytes", gaps, nil, []elfdata.Range{r(0x1800, 0x1810), r(0x1c00, 0x2000)})

	// What is refused is counted under its reason and gives nil.
	refused := func(name, why string, sp ehSpec, mod func(b []byte, lay ehLay)) {
		t.Helper()
		before := elfdata.RefusalCount(why)
		if got := unsure(buildEH(sp, mod)); got != nil {
			t.Errorf("%s: %v, want nil", name, got)
		}
		if elfdata.RefusalCount(why) != before+1 {
			t.Errorf("%s: not counted as %q", name, why)
		}
	}
	le := binary.LittleEndian
	noSections := func(b []byte, lay ehLay) { le.PutUint64(b[40:], 0); le.PutUint16(b[60:], 0) }
	refused("FDE across the PT_LOADs", "FDE code outside the segments", ehSpec{cies: zR, fdes: []ehFDE{{0, 0x1400, 0x800}}, two: true}, nil)
	refused("range past the end of the address space", "FDE code outside the segments", ehSpec{cies: zR, fdes: []ehFDE{{0, 0x1000, 0xffffffff}}}, nil)
	refused("less than half covered", "coverage under half", ehSpec{cies: zR, fdes: []ehFDE{{0, 0x1000, 0x400}}}, nil)
	refused("unknown augmentation", "CIE", ehSpec{cies: []ehCIE{{1, "zRX", 0x1b}}, fdes: basic}, nil)
	refused("table cut off", "FDE table too large or truncated", ehSpec{cies: zR, fdes: []ehFDE{{0, 0x1000, 0x800}, {0, 0x1800, 0x400}}},
		func(b []byte, lay ehLay) { noSections(b, lay); le.PutUint32(b[lay.hdrOff+8:], 1000) })
	refused("go binary", "go binary", ehSpec{cies: zR, fdes: basic}, func(b []byte, lay ehLay) { copy(b[lay.namesOff+17:], ".gopclntab\x00") })
	if t.Failed() {
		return
	}
	// A truly truncated file: the table is cut in the middle (no section headers).
	b, lay := buildEHL(ehSpec{cies: zR, fdes: []ehFDE{{0, 0x1000, 0x800}, {0, 0x1800, 0x400}}}, noSections)
	before := elfdata.RefusalCount("FDE table too large or truncated")
	if got := unsure(b[:lay.tableOff+12]); got != nil {
		t.Errorf("truncated table: %v, want nil", got)
	}
	if elfdata.RefusalCount("FDE table too large or truncated") != before+1 {
		t.Error("the truncated table is not counted")
	}
	// More to read than the cap (4 MiB): a gap of 4.5 MiB of padding.
	big := ehSpec{cies: zR, fdes: []ehFDE{{0, 0x1000, 0x580000}}, textSize: 10 << 20, fill: 0x90}
	refused("read cap", "read cap", big, nil)
}

func FuzzFSUnsure(f *testing.F) {
	zR := []ehCIE{{1, "zR", 0x1b}}
	f.Add(buildEH(ehSpec{cies: zR, fdes: []ehFDE{{0, 0x1000, 0xc00}}}, nil))
	f.Add(buildEH(ehSpec{cies: zR, fdes: []ehFDE{{0, 0x1000, 0xc00}}, two: true}, nil))
	f.Add(buildEH(ehSpec{
		cies: []ehCIE{{1, "zR", 0x1b}, {3, "zPLR", 0x04}, {1, "zRS", 0x1c}, {3, "zRB", 0x00}},
		fdes: []ehFDE{{3, 0x1a00, 0x200}, {2, 0x1800, 0x200}, {1, 0x1440, 0x3c0}, {0, 0x1000, 0x400}},
	}, nil))
	f.Add([]byte("\x7fELF\x02\x01\x01"))
	f.Fuzz(func(t *testing.T, b []byte) {
		check := func(what string, rs []elfdata.Range) {
			var prev uint64
			for i, r := range rs {
				if r.Start >= r.End || r.End > uint64(len(b)) || i > 0 && r.Start < prev {
					t.Fatalf("%s: bad range %v in %v (file of %d bytes)", what, r, rs, len(b))
				}
				prev = r.End
			}
		}
		check("FSUnsure", elfdata.FSUnsure(bytes.NewReader(b), int64(len(b))))
		data, unsure, _ := elfdata.Analyze(bytes.NewReader(b), int64(len(b)))
		check("Analyze data", data)
		check("Analyze unsure", unsure)
		check("Ranges", elfdata.Ranges(bytes.NewReader(b), int64(len(b))))
	})
}
