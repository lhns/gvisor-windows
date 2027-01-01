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
	"fmt"
	"math/rand"
	"os"
	"reflect"
	"runtime"
	"sort"
	"sync"
	"testing"
	"time"
)

// The fast length path (ADR 0068) against step. Its failure mode is a wrong
// length that desyncs the sweep past an %fs instruction, which nothing at run
// time notices, so these tests are its safety.

// fastMismatches collects the first differences between fastStep and step.
type fastMismatches struct {
	mu   sync.Mutex
	n    int
	msgs []string
}

// check compares fastStep and step at off; it reports whether fastStep took
// the instruction.
func (m *fastMismatches) check(code []byte, off int) bool {
	f, fnext, fok, fast := fastStep(code, off)
	if !fast {
		return false
	}
	x, next, ok := step(code, off)
	d := fastDiff(f, fnext, x, next, ok)
	if d == "" && !fok {
		d = "fast without ok"
	}
	if d != "" {
		m.mu.Lock()
		m.n++
		if len(m.msgs) < 30 {
			m.msgs = append(m.msgs, fmt.Sprintf("at %#x % x: %s", off, code[off:min(len(code), off+15)], d))
		}
		m.mu.Unlock()
	}
	return true
}

func (m *fastMismatches) report(t *testing.T, what string) {
	t.Helper()
	for _, s := range m.msgs {
		t.Error(s)
	}
	if m.n > 0 {
		t.Fatalf("%s: %d differences between the fast path and step", what, m.n)
	}
}

// TestDecodeFastEnum: for every opcode the fast tables take, with REX and
// without, every ModRM byte, every SIB byte where there is one and a few
// displacement/immediate patterns, fastStep either defers or gives what step
// gives. WINSTUB_FASTENUM=1 enumerates all REX bytes, all SIB bytes and four
// patterns (the fsscan job); otherwise a subset.
func TestDecodeFastEnum(t *testing.T) {
	full := os.Getenv("WINSTUB_FASTENUM") == "1"
	rexes := []int{-1, 0x40, 0x41, 0x44, 0x48, 0x4C, 0x4F}
	sibs := []int{0x00, 0x24, 0x25, 0x65, 0xE5, 0xFF}
	pats := [][]byte{{0x00}, {0x80, 0x7F}}
	if full {
		rexes = []int{-1}
		for r := 0x40; r <= 0x4F; r++ {
			rexes = append(rexes, r)
		}
		sibs = nil
		for s := 0; s < 256; s++ {
			sibs = append(sibs, s)
		}
		pats = append(pats, []byte{0xFF}, []byte{0x12, 0xF4, 0x56, 0x9A, 0x01, 0xFE, 0x33, 0x88})
	}
	const at = 3 // (the instruction does not start at 0: targets count from off)
	var m fastMismatches
	var accepted [17]int
	var wg sync.WaitGroup
	for ri, rex := range rexes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code := make([]byte, at+32)
			build := func(head []byte, modrm, sib int, pat []byte) {
				for i := range code {
					code[i] = pat[i%len(pat)]
				}
				n := copy(code[at:], head)
				code[at+n] = byte(modrm)
				if sib >= 0 {
					code[at+n+1] = byte(sib)
				}
			}
			for two := 0; two < 2; two++ {
				for op := 0; op < 256; op++ {
					var head []byte
					if rex >= 0 {
						head = append(head, byte(rex))
					}
					e := fastOne[op]
					if two == 1 {
						head, e = append(head, 0x0F), fastTwo[op]
					}
					head = append(head, byte(op))
					// Every next byte with the first pattern; the rest only for
					// what the fast path takes.
					taken := false
					for modrm := 0; modrm < 256; modrm++ {
						build(head, modrm, -1, pats[0])
						taken = m.check(code, at) || taken
					}
					if !taken {
						continue
					}
					for modrm := 0; modrm < 256; modrm++ {
						sibList := []int{-1}
						if e.modrm && modrm&7 == 4 && modrm>>6 != 3 {
							sibList = sibs
						}
						for _, sib := range sibList {
							for _, pat := range pats {
								build(head, modrm, sib, pat)
								if m.check(code, at) {
									accepted[ri]++
								}
							}
						}
					}
				}
			}
		}()
	}
	wg.Wait()
	m.report(t, "enumeration")
	total := 0
	for _, n := range accepted {
		total += n
	}
	t.Logf("SCAN fast enumeration (full %v): %d encodings taken by the fast path", full, total)
	if total == 0 {
		t.Fatal("the fast path took nothing")
	}
	// Some it must take, some it must leave.
	take := []string{"\x48\x8b\x05\x10\x00\x00\x00", "\x8b\x05\x10\x00\x00\x00", "\x48\x8d\x3d\xf0\xff\xff\xff", "\xe8\x00\x01\x00\x00",
		"\xe9\xfb\xff\xff\xff", "\x0f\x84\x10\x00\x00\x00", "\x75\xfe", "\xc3", "\x90", "\x0f\x1f\x44\x00\x00", "\x41\xff\xe3", "\x48\xb8\x01\x02\x03\x04\x05\x06\x07\x08"}
	leave := []string{"\x64\x48\x8b\x04\x25\x28\x00\x00\x00", "\x0f\x05", "\x66\x0f\x1f\x44\x00\x00", "\xf3\x0f\x1e\xfa", "\x48\x0f\x1f\x00", "\x41\x90",
		"\x48\x64\x8b\x00", "\x0f\x0b", "\xcc", "\xf0\x48\x0f\xb1\x0a", "\x8d\xc0", "\xc5\xf8\x77", "\x48\xc3"}
	for _, s := range append(take, leave...) {
		code := append([]byte(s), make([]byte, 16)...)
		if want := contains(take, s); m.check(code, 0) != want {
			t.Errorf("% x: fast path taken %v, want %v", s, !want, want)
		}
	}
	if _, _, _, fast := fastStep([]byte("\x90"+string(make([]byte, 13))), 0); fast {
		t.Error("the fast path takes an instruction within 15 bytes of the end")
	}
	m.report(t, "examples")
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// fastTexts are the texts of scanTexts and the executable segments of the
// ELF files in WINSTUB_FASTSCAN_BINARIES (large ones, ClickHouse among them:
// TestScanDifferential would take too long on them).
func fastTexts(t *testing.T) map[string][]byte {
	texts := scanTexts(t)
	addELFTexts(t, texts, "WINSTUB_FASTSCAN_BINARIES")
	return texts
}

// TestDecodeFastOffsets: at every offset of the texts (4M random offsets of
// those over 8 MiB), fastStep either defers or gives what step gives.
func TestDecodeFastOffsets(t *testing.T) {
	for name, code := range fastTexts(t) {
		var m fastMismatches
		var offs []int
		if len(code) > 8<<20 {
			r := rand.New(rand.NewSource(int64(len(code))))
			offs = make([]int, 4<<20)
			for i := range offs {
				offs[i] = r.Intn(len(code))
			}
		}
		n := len(code)
		if offs != nil {
			n = len(offs)
		}
		workers := runtime.GOMAXPROCS(0)
		taken := make([]int, workers)
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := w; i < n; i += workers {
					off := i
					if offs != nil {
						off = offs[i]
					}
					if m.check(code, off) {
						taken[w]++
					}
				}
			}()
		}
		wg.Wait()
		sum := 0
		for _, k := range taken {
			sum += k
		}
		t.Logf("SCAN fast offsets %s: %d of %d offsets taken by the fast path", name, sum, n)
		m.report(t, name)
	}
}

// scanWithMode runs scanTextWant with the fast path in mode.
func scanWithMode(mode int, code []byte, from int, want fsWant, stops []int) *scanResult {
	defer func(m int) { fastScanMode = m }(fastScanMode)
	fastScanMode = mode
	return scanTextWant(code, from, 0, want, stops)
}

// fastEqual checks that the scans of code with the fast path on, off and in
// check mode are identical.
// It returns how long the scans took without and with the fast path.
func fastEqual(t *testing.T, name string, code []byte, from int, want fsWant, stops []int, check bool) (tOff, tOn time.Duration) {
	t.Helper()
	t0 := time.Now()
	off := scanWithMode(fastScanOff, code, from, want, stops)
	t1 := time.Now()
	on := scanWithMode(fastScanOn, code, from, want, stops)
	tOff, tOn = t1.Sub(t0), time.Since(t1)
	if !reflect.DeepEqual(off, on) {
		t.Fatalf("%s from %d, want %d, %d stops: the scan differs with the fast path: %s", name, from, want, len(stops), fastScanDiff(off, on))
	}
	if check {
		if c := scanWithMode(fastScanCheck, code, from, want, stops); !reflect.DeepEqual(off, c) {
			t.Fatalf("%s from %d: the scan differs in check mode: %s", name, from, fastScanDiff(off, c))
		}
	}
	return
}

// fastScanDiff is sameScan with the padding runs.
func fastScanDiff(a, b *scanResult) string {
	if d := sameScan(a, b); d != "" {
		return d
	}
	if len(a.pads) != len(b.pads) {
		return fmt.Sprintf("%d / %d padding runs", len(a.pads), len(b.pads))
	}
	for i := range a.pads {
		if a.pads[i] != b.pads[i] {
			return fmt.Sprintf("padding run %d: %+v / %+v", i, a.pads[i], b.pads[i])
		}
	}
	return fmt.Sprintf("%+v / %+v", *a, *b)
}

// TestScanFastEqual: the sweep gives byte-identical results with the fast path
// on and off: on the texts, on random bytes and on random instruction streams
// rich in what the fast path takes, %fs instructions and syscalls, with chunks
// and stops.
func TestScanFastEqual(t *testing.T) {
	chunk, procs := scanMinChunk, runtime.GOMAXPROCS(0)
	defer func() { scanMinChunk = chunk; runtime.GOMAXPROCS(procs) }()
	stopsEvery := func(n, d int) []int {
		var s []int
		for a := d / 3; a < n; a += d {
			s = append(s, a)
		}
		return s
	}
	for name, code := range fastTexts(t) {
		big := len(code) > 32<<20
		tOff, tOn := fastEqual(t, name, code, 0, fsAll, nil, false)
		t.Logf("SCAN fast %s: %d bytes, scan %v without the fast path, %v with it", name, len(code), tOff, tOn)
		fastEqual(t, name, code, 7, fsUnproven, stopsEvery(len(code), 40009), false)
		if !big {
			fastEqual(t, name, code, 0, fsNone, nil, false)
			runtime.GOMAXPROCS(8)
			scanMinChunk = 4 << 10
			fastEqual(t, name+" (many chunks)", code, 3, fsAll, stopsEvery(len(code), 100003), false)
			scanMinChunk = chunk
			runtime.GOMAXPROCS(procs)
		}
	}
	// The opcodes the fast path takes, for the streams.
	var ops [][]byte
	for op := 0; op < 256; op++ {
		if fastOne[op].ok {
			ops = append(ops, []byte{byte(op)})
		}
		if fastTwo[op].ok {
			ops = append(ops, []byte{0x0F, byte(op)})
		}
	}
	r := rand.New(rand.NewSource(68))
	runtime.GOMAXPROCS(8)
	scanMinChunk = 4 << 10
	for i := 0; i < 400; i++ {
		var code []byte
		if i < 200 {
			code = make([]byte, 16<<10+r.Intn(48<<10))
			r.Read(code)
		} else {
			code = fastStream(r, 16<<10+r.Intn(48<<10), ops)
		}
		var stops []int
		for k := r.Intn(4); k > 0; k-- {
			stops = append(stops, r.Intn(len(code)))
		}
		sort.Ints(stops)
		name := fmt.Sprintf("random %d", i)
		fastEqual(t, name, code, r.Intn(16), fsAll, stops, true)
		fastEqual(t, name, code, 0, fsUnproven, nil, true)
	}
}

// fastStream returns a random instruction stream of about n bytes: instructions
// step decodes, most starting with an opcode the fast path takes, with %fs
// instructions, syscalls and nop padding among them.
func fastStream(r *rand.Rand, n int, ops [][]byte) []byte {
	var out []byte
	buf := make([]byte, 32)
	pads := [][]byte{{0x90}, {0x66, 0x90}, {0x0F, 0x1F, 0x00}, {0x0F, 0x1F, 0x40, 0x00}, {0x0F, 0x1F, 0x44, 0x00, 0x00},
		{0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00}, {0x0F, 0x1F, 0x80, 0, 0, 0, 0}, {0x66, 0x2E, 0x0F, 0x1F, 0x84, 0, 0, 0, 0, 0}, {0xF3, 0x0F, 0x1E, 0xFA}}
	for len(out) < n {
		r.Read(buf)
		switch k := r.Intn(20); {
		case k < 13:
			i := 0
			if r.Intn(3) == 0 {
				buf[0], i = 0x40|byte(r.Intn(16)), 1
			}
			op := ops[r.Intn(len(ops))]
			copy(buf[i:], op)
			if r.Intn(4) == 0 { // (a rip-relative operand, if it has a ModRM byte)
				buf[i+len(op)] = byte(r.Intn(8))<<3 | 5
			}
		case k < 15:
			buf[0] = 0x64
			if r.Intn(2) == 0 {
				copy(buf, []byte{0x64, 0x48, 0x8B, 0x04, 0x25})
			}
		case k == 15:
			buf[0], buf[1] = 0x0F, 0x05
		case k < 18:
			p := pads[r.Intn(len(pads))]
			out = append(out, p...)
			continue
		}
		if x, _, ok := step(buf, 0); ok {
			out = append(out, buf[:x.n]...)
		}
	}
	return out
}
