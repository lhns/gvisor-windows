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

// Command bcount (probe-m6-bcount, never merge) counts what exact code boundaries
// would change in winstub's %gs scan of a set of ELF files: the sites the real sweep
// finds today (S0: data ranges of elfdata masked, unsure ends as stops, as in
// production) against the same sweep with the boundaries of a set as extra stops.
//
//	bcount -root DIR -list FILES -mdi MDI.tsv
//
// FILES: one path per line (relative to DIR). MDI.tsv: path, sidecar path (the
// decompressed .gnu_debugdata ELF), decompress ns; one line per file that has one.
package main

import (
	"bufio"
	"bytes"
	"debug/elf"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"gvisor.dev/gvisor/pkg/sentry/mm/elfdata"
	"gvisor.dev/gvisor/pkg/sentry/platform/winstub"
)

var setNames = []string{"B1", "B1x", "B2", "B3", "U"}

const (
	kB1 = iota
	kB1x
	kB2
	kB3
	kU
	nSets
)

type extent struct {
	s, e int // file offsets
	kind string
}

type mdiInfo struct {
	side string
	ns   int64
}

type setStat struct {
	bounds             int
	inData             int // boundaries dropped: strictly inside a data range
	addReal, addLook   int
	lostReal, lostLook int
	s4Missed           int // odd shape-4 cases this set's scan misses
	s4Added            int // odd shape-4 cases missing in S0 and found by this set
}

type fileStat struct {
	name                string
	text                int
	s0                  int
	sets                [nSets]setStat
	s4Odd, s4Even       int
	s4OddS0Miss         int
	s4OddNotReal        int
	symNs, fdeNs, mdiNs int64
	mdiParseNs          int64
	fdeWhy              string
	lazy                bool
	b3Note              string
}

type sample struct {
	set, file string
	off, va   int
	sec, why  string
	bytes     string
}

var (
	samples    [nSets][]sample
	sampleSeen [nSets]int
	lostSample [nSets][]sample
	s4Samples  []string
)

func main() {
	root := flag.String("root", ".", "root of the extracted image")
	list := flag.String("list", "", "file with the paths to scan")
	mdiPath := flag.String("mdi", "", "tsv of the decompressed .gnu_debugdata sidecars")
	flag.Parse()
	mdi := map[string]mdiInfo{}
	if *mdiPath != "" {
		b, err := os.ReadFile(*mdiPath)
		if err != nil {
			fatal(err)
		}
		for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			f := strings.Split(l, "\t")
			if len(f) == 3 {
				ns, _ := strconv.ParseInt(f[2], 10, 64)
				mdi[f[0]] = mdiInfo{f[1], ns}
			}
		}
	}
	lb, err := os.ReadFile(*list)
	if err != nil {
		fatal(err)
	}
	var stats []*fileStat
	nNonX, nLazy := 0, 0
	for _, p := range strings.Split(strings.TrimSpace(string(lb)), "\n") {
		if p == "" {
			continue
		}
		st, ok := safeProbe(*root, p, mdi[p])
		if !ok {
			nNonX++
			continue
		}
		if st.lazy {
			nLazy++
		}
		stats = append(stats, st)
	}
	report(stats, nNonX, nLazy)
}

func safeProbe(root, path string, mi mdiInfo) (st *fileStat, ok bool) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Printf("PANIC %s: %v\n", path, r)
			st, ok = nil, false
		}
	}()
	return probe(root, path, mi)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

// symBounds returns the file offsets of the symbols of syms that start in an
// executable segment (functions and untyped labels), and the extents of the
// sized functions.
func symBounds(syms []elf.Symbol, segs []*elf.Prog, kind string) (b []int, ex []extent) {
	var zero []int
	for _, s := range syms {
		if s.Name == "oatlastword" || s.Name == "oatbsslastword" {
			continue // (the last word of the text, not an instruction)
		}
		if s.Section == elf.SHN_UNDEF || s.Section == elf.SHN_ABS {
			continue
		}
		t := elf.ST_TYPE(s.Info)
		if t != elf.STT_FUNC && t != elf.STT_NOTYPE && t != elf.STT_GNU_IFUNC {
			continue
		}
		o, ok := vaToOff(segs, s.Value)
		if !ok {
			continue
		}
		b = append(b, o)
		if t == elf.STT_FUNC && s.Size > 0 && s.Size <= 4<<20 {
			ex = append(ex, extent{o, o + int(s.Size), kind + ":" + s.Name})
		} else if s.Size == 0 {
			zero = append(zero, o)
		}
	}
	// A label without a size (assembly) reaches up to the next symbol, at most 64 KiB.
	sorted := uniq(slices.Clone(b))
	for _, o := range uniq(zero) {
		i, _ := slices.BinarySearch(sorted, o+1)
		e := o + 64<<10
		if i < len(sorted) {
			e = min(e, sorted[i])
		}
		ex = append(ex, extent{o, e, kind + "0"})
	}
	return
}

func vaToOff(segs []*elf.Prog, va uint64) (int, bool) {
	for _, p := range segs {
		if va >= p.Vaddr && va < p.Vaddr+p.Filesz {
			return int(p.Off + va - p.Vaddr), true
		}
	}
	return 0, false
}

func findSym(name string, lists ...[]elf.Symbol) (uint64, bool) {
	for _, l := range lists {
		for _, s := range l {
			if s.Name == name {
				return s.Value, true
			}
		}
	}
	return 0, false
}

func uniq(a []int) []int {
	slices.Sort(a)
	return slices.Compact(a)
}

// stepper memoizes in-step decodes from function starts: the instruction starts
// step reaches from s before the first undecodable byte (or bad prefix) or e.
type stepper struct {
	code []byte
	lo   int
	memo map[[2]int][]int
	fail map[[2]int]int
}

func (st *stepper) reach(s, e int) ([]int, int) {
	k := [2]int{s, e}
	if r, ok := st.memo[k]; ok {
		return r, st.fail[k]
	}
	var out []int
	fail := -1
	if s < st.lo {
		st.memo[k], st.fail[k] = nil, s
		return nil, s
	}
	for o := s - st.lo; o < e-st.lo && o < len(st.code); {
		x := winstub.ProbeStep(st.code, o)
		if !x.OK || x.BadPfx {
			fail = o + st.lo
			break
		}
		out = append(out, o+st.lo)
		o += x.N
	}
	st.memo[k], st.fail[k] = out, fail
	return out, fail
}

// classify says whether the site at file offset off is real: inside an extent and
// reached in step from its start. why describes a look-alike.
func classify(st *stepper, ex []extent, off int) (bool, string) {
	i := sort.Search(len(ex), func(i int) bool { return ex[i].s > off })
	why := "no function extent"
	for j, n := i-1, 0; j >= 0 && n < 64; j, n = j-1, n+1 {
		x := ex[j]
		if off >= x.e {
			continue
		}
		r, fail := st.reach(x.s, x.e)
		if _, ok := slices.BinarySearch(r, off); ok {
			return true, x.kind
		}
		if fail >= 0 && fail <= off {
			why = fmt.Sprintf("%s+%#x: undecodable at +%#x", x.kind, off-x.s, fail-x.s)
		} else {
			why = fmt.Sprintf("%s+%#x: decode from the start steps over it", x.kind, off-x.s)
		}
	}
	return false, why
}

func secName(f *elf.File, off int) string {
	for _, s := range f.Sections {
		if s.Type != elf.SHT_NOBITS && uint64(off) >= s.Offset && uint64(off) < s.Offset+s.Size {
			return s.Name
		}
	}
	return "?"
}

func hexAround(b []byte, off int) string {
	lo, hi := max(0, off-16), min(len(b), off+16)
	return hex.EncodeToString(b[lo:off]) + "|" + hex.EncodeToString(b[off:hi])
}

var bootRe = regexp.MustCompile(`(^|/)boot(-[^/]*)?\.oat$|(^|/)libart\.so$`)

func probe(root, path string, mi mdiInfo) (*fileStat, bool) {
	full := filepath.Join(root, path)
	b, err := os.ReadFile(full)
	if err != nil || len(b) < 64 || !bytes.Equal(b[:4], []byte("\x7fELF")) {
		return nil, false
	}
	f, err := elf.NewFile(bytes.NewReader(b))
	if err != nil || f.Machine != elf.EM_X86_64 {
		return nil, false
	}
	var segs []*elf.Prog
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && p.Filesz > 0 {
			segs = append(segs, p)
		}
	}
	if len(segs) == 0 {
		return nil, false
	}
	st := &fileStat{name: path}
	r := bytes.NewReader(b)
	data, unsure, lazy := elfdata.Analyze(r, int64(len(b)))
	if lazy {
		st.lazy = true
		return st, true
	}
	data = elfdata.Union(data, elfdata.OatGaps(r, int64(len(b))))

	// Boundary sets (file offsets) and function extents.
	var bset [nSets][]int
	var ex []extent
	t0 := time.Now()
	dsyms, _ := f.DynamicSymbols()
	ssyms, _ := f.Symbols()
	b1, e1 := symBounds(append(slices.Clone(dsyms), ssyms...), segs, "sym")
	st.symNs = time.Since(t0).Nanoseconds()
	bset[kB1], ex = b1, append(ex, e1...)
	var msyms []elf.Symbol
	if mi.side != "" {
		t0 = time.Now()
		if mf, err := elf.Open(mi.side); err == nil {
			msyms, _ = mf.Symbols()
			mf.Close()
		}
		b1x, e1x := symBounds(msyms, segs, "mdi")
		st.mdiParseNs = time.Since(t0).Nanoseconds()
		st.mdiNs = mi.ns
		bset[kB1x], ex = b1x, append(ex, e1x...)
	}
	t0 = time.Now()
	fdes, why := elfdata.ProbeFDEList(r, int64(len(b)))
	st.fdeNs = time.Since(t0).Nanoseconds()
	st.fdeWhy = why
	for _, d := range fdes {
		bset[kB2] = append(bset[kB2], int(d.Start))
		ex = append(ex, extent{int(d.Start), int(d.End), "fde"})
	}
	if filepath.Base(path) == "libart.so" {
		for i, l := range [][]elf.Symbol{dsyms, ssyms, msyms} {
			src := []string{"dynsym", "symtab", "mdi"}[i]
			nn := 0
			for _, y := range l {
				if strings.Contains(strings.ToLower(y.Name), "nterp") {
					nn++
					if nn <= 40 {
						fmt.Printf("NTERPSYM %s %s %s value %#x size %d type %v\n", path, src, y.Name, y.Value, y.Size, elf.ST_TYPE(y.Info))
					}
				}
			}
			fmt.Printf("NTERPSYM %s %s: %d nterp symbols (of %d)\n", path, src, nn, len(l))
		}
		st.b3Note = "artNterpAsmInstructionStart/End not found"
	}
	if s, ok := findSym("artNterpAsmInstructionStart", dsyms, ssyms, msyms); ok {
		e, ok2 := findSym("artNterpAsmInstructionEnd", dsyms, ssyms, msyms)
		switch {
		case !ok2:
			st.b3Note = fmt.Sprintf("start %#x, no end symbol", s)
		default:
			n := (e - s) / 128
			st.b3Note = fmt.Sprintf("start %#x end %#x: %d bytes = %d x 128 + %d, start %% 128 = %d", s, e, e-s, n, (e-s)%128, s%128)
			on, off := 0, 0
			for _, l := range [][]elf.Symbol{dsyms, ssyms, msyms} {
				for _, y := range l {
					if y.Value > s && y.Value < e && y.Name != "" {
						if (y.Value-s)%128 == 0 {
							on++
						} else {
							off++
							if off <= 5 {
								st.b3Note += fmt.Sprintf("; off-stride symbol %s at +%#x", y.Name, y.Value-s)
							}
						}
					}
				}
			}
			st.b3Note += fmt.Sprintf("; symbols inside on stride %d, off stride %d", on, off)
			for va := s; va+128 <= e; va += 128 {
				if o, ok := vaToOff(segs, va); ok {
					bset[kB3] = append(bset[kB3], o)
					ex = append(ex, extent{o, o + 128, fmt.Sprintf("nterp#%d", (va-s)/128)})
				}
			}
		}
	}
	for k := 0; k < kU; k++ {
		bset[kU] = append(bset[kU], bset[k]...)
	}
	for k := range bset {
		bset[k] = uniq(bset[k])
		st.sets[k].bounds = len(bset[k])
	}
	sort.Slice(ex, func(i, j int) bool { return ex[i].s < ex[j].s })

	for _, p := range segs {
		lo, hi := int(p.Off)&^0xfff, min(len(b), int(p.Off+p.Filesz))
		if lo >= hi {
			continue
		}
		code := slices.Clone(b[lo:hi])
		n := len(code)
		st.text += int(p.Filesz)
		for _, d := range data {
			if s, e := max(int(d.Start), lo), min(int(d.End), hi); s < e {
				winstub.ProbeMask(code, s-lo, e-lo)
			}
		}
		var prod []int
		for _, u := range unsure {
			if h := int(u.End) - lo; h > 0 && h < n && int(u.Start) < hi {
				prod = append(prod, h)
			}
		}
		prod = uniq(prod)
		s0 := map[int]bool{}
		for _, s := range winstub.ProbeGSSites(code, prod) {
			s0[s.Off] = true
		}
		st.s0 += len(s0)
		sp := &stepper{code: code, lo: lo, memo: map[[2]int][]int{}, fail: map[[2]int]int{}}
		var got [nSets]map[int]bool
		for k := range bset {
			ss := &st.sets[k]
			stops := slices.Clone(prod)
			extra := 0
			for _, x := range bset[k] {
				if c := x - lo; c > 0 && c < n {
					if inData(data, x) {
						ss.inData++
						continue
					}
					stops = append(stops, c)
					extra++
				}
			}
			stops = uniq(stops)
			if extra == 0 {
				got[k] = s0
				continue
			}
			got[k] = map[int]bool{}
			for _, s := range winstub.ProbeGSSites(code, stops) {
				got[k][s.Off] = true
			}
			for _, c := range sortedKeys(got[k]) {
				if s0[c] {
					continue
				}
				real, why := classify(sp, ex, c+lo)
				if real {
					ss.addReal++
				} else {
					ss.addLook++
					sampleSeen[k]++
					// (every 7th one, to spread the samples over the files)
					if len(samples[k]) < 20 && (sampleSeen[k]%7 == 1) {
						samples[k] = append(samples[k], sample{setNames[k], path, c + lo, int(p.Vaddr) + c + lo - int(p.Off), secName(f, c+lo), why, hexAround(code, c)})
					}
				}
			}
			for _, c := range sortedKeys(s0) {
				if got[k][c] {
					continue
				}
				real, why := classify(sp, ex, c+lo)
				if real {
					ss.lostReal++
				} else {
					ss.lostLook++
				}
				if len(lostSample[k]) < 10 {
					lostSample[k] = append(lostSample[k], sample{setNames[k], path, c + lo, int(p.Vaddr) + c + lo - int(p.Off), secName(f, c+lo), fmt.Sprintf("real=%v %s", real, why), hexAround(code, c)})
				}
			}
		}
		// Shape 4: after an unconditional transfer, zeros up to a rewritable %gs
		// instruction at a 16-aligned address.
		for a := (lo + 15) &^ 15; a < hi; a += 16 {
			c := a - lo
			if code[c] == 0 || bytes.IndexByte(code[c:min(n, c+5)], 0x65) < 0 {
				continue
			}
			x := winstub.ProbeStep(code, c)
			if !x.Rewritable {
				continue
			}
			z := 0
			for c-z-1 >= 0 && code[c-z-1] == 0 && z < 127 {
				z++
			}
			if z == 0 {
				continue
			}
			tl := 0
			for l := 1; l <= 15 && c-z-l >= 0; l++ {
				if y := winstub.ProbeStep(code, c-z-l); y.OK && y.N == l && y.Uncond {
					tl = l
					break
				}
			}
			if tl == 0 {
				continue
			}
			if z%2 == 0 {
				st.s4Even++
				continue
			}
			st.s4Odd++
			real, _ := classify(sp, ex, a)
			if !real {
				st.s4OddNotReal++
			}
			if !s0[c] {
				st.s4OddS0Miss++
			}
			in := ""
			for k := range bset {
				if got[k][c] {
					in += " " + setNames[k]
					if !s0[c] {
						st.sets[k].s4Added++
					}
				} else {
					st.sets[k].s4Missed++
				}
			}
			if len(s4Samples) < 40 {
				s4Samples = append(s4Samples, fmt.Sprintf("%s off %#x va %#x z=%d transfer %d bytes real=%v S0=%v sets:%s  %s", path, a, int(p.Vaddr)+a-int(p.Off), z, tl, real, s0[c], in, hexAround(code, c)))
			}
		}
		knownCase(path, f, segs, p, code, lo, s0, got, sp, ex)
	}
	return st, true
}

// inData reports whether x lies strictly inside a data range (masked with nops).
func inData(data []elfdata.Range, x int) bool {
	i := sort.Search(len(data), func(i int) bool { return int(data[i].End) > x })
	return i < len(data) && int(data[i].Start) < x
}

func sortedKeys(m map[int]bool) []int {
	var out []int
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// knownCase reports libart+0x201780 (vaddr; also as a file offset).
func knownCase(path string, f *elf.File, segs []*elf.Prog, p *elf.Prog, code []byte, lo int, s0 map[int]bool, got [nSets]map[int]bool, sp *stepper, ex []extent) {
	if filepath.Base(path) != "libart.so" {
		return
	}
	const va = 0x201780
	try := func(label string, off int) {
		c := off - lo
		if c < 0 || c >= len(code) {
			return
		}
		x := winstub.ProbeStep(code, c)
		real, why := classify(sp, ex, off)
		fmt.Printf("KNOWN %s %s file off %#x: insn %s n=%d gs=%v rewritable=%v; S0=%v", path, label, off, x.Op, x.N, x.GS, x.Rewritable, s0[c])
		for k := range got {
			fmt.Printf(" %s=%v", setNames[k], got[k][c])
		}
		fmt.Printf("; real=%v (%s); bytes %s\n", real, why, hexAround(code, c))
		for _, e := range ex {
			if e.s <= off && off < e.e {
				fmt.Printf("KNOWN   extent %s [%#x,%#x)\n", e.kind, e.s, e.e)
			}
		}
	}
	if o, ok := vaToOff([]*elf.Prog{p}, va); ok {
		try("va 0x201780", o)
	}
	if va >= int(p.Off) && va < int(p.Off+p.Filesz) {
		try("offset 0x201780", va)
	}
}

func report(stats []*fileStat, nNonX, nLazy int) {
	fmt.Printf("files scanned %d (lazy, not swept: %d), not x86-64 ELF with exec segments: %d\n", len(stats), nLazy, nNonX)
	var tot, boot fileStat
	add := func(a *fileStat, s *fileStat) {
		a.text += s.text
		a.s0 += s.s0
		a.s4Odd += s.s4Odd
		a.s4Even += s.s4Even
		a.s4OddS0Miss += s.s4OddS0Miss
		a.s4OddNotReal += s.s4OddNotReal
		a.symNs += s.symNs
		a.fdeNs += s.fdeNs
		a.mdiNs += s.mdiNs
		a.mdiParseNs += s.mdiParseNs
		for k := range s.sets {
			x, y := &a.sets[k], s.sets[k]
			x.bounds += y.bounds
			x.addReal += y.addReal
			x.addLook += y.addLook
			x.lostReal += y.lostReal
			x.lostLook += y.lostLook
			x.s4Missed += y.s4Missed
			x.s4Added += y.s4Added
			x.inData += y.inData
		}
	}
	for _, s := range stats {
		add(&tot, s)
		if bootRe.MatchString(s.name) {
			fmt.Printf("boot/libart total includes %s\n", s.name)
			add(&boot, s)
		}
	}
	table := func(title string, s *fileStat) {
		fmt.Printf("\n== %s: text %d bytes, S0 %d %%gs sites; shape-4 odd %d (S0 misses %d, not real %d), even %d\n", title, s.text, s.s0, s.s4Odd, s.s4OddS0Miss, s.s4OddNotReal, s.s4Even)
		fmt.Printf("%-4s %9s %9s %9s %9s %9s %9s %9s %10s %7s\n", "set", "bounds", "addReal", "addLook", "lostReal", "lostLook", "s4added", "s4missed", "bytes(u32)", "inData")
		for k, n := range setNames {
			x := s.sets[k]
			fmt.Printf("%-4s %9d %9d %9d %9d %9d %9d %9d %10d %7d\n", n, x.bounds, x.addReal, x.addLook, x.lostReal, x.lostLook, x.s4Added, x.s4Missed, 4*x.bounds, x.inData)
		}
		fmt.Printf("extract time: symbols %.1f ms, FDEs %.1f ms, mini debug info xz %.1f ms + parse %.1f ms\n", float64(s.symNs)/1e6, float64(s.fdeNs)/1e6, float64(s.mdiNs)/1e6, float64(s.mdiParseNs)/1e6)
	}
	table("TOTAL", &tot)
	table("BOOT IMAGE (boot*.oat) + libart.so", &boot)
	for _, s := range stats {
		if filepath.Base(s.name) == "libart.so" || strings.Contains(s.name, "boot.oat") {
			table(s.name, s)
		}
	}
	for _, s := range stats {
		if s.b3Note != "" {
			fmt.Printf("\nB3 %s: %s\n", s.name, s.b3Note)
		}
	}
	top := func(title string, key func(*fileStat) int) {
		ss := slices.Clone(stats)
		sort.SliceStable(ss, func(i, j int) bool { return key(ss[i]) > key(ss[j]) })
		fmt.Printf("\n== top files by %s\n", title)
		for _, s := range ss[:min(15, len(ss))] {
			if key(s) == 0 {
				break
			}
			u := s.sets[kU]
			fmt.Printf("%6d  %s  (S0 %d; U addReal %d addLook %d lostReal %d lostLook %d; s4 odd %d S0miss %d Umissed %d; bounds B1 %d B1x %d B2 %d B3 %d; fde %q)\n", key(s), s.name, s.s0, u.addReal, u.addLook, u.lostReal, u.lostLook, s.s4Odd, s.s4OddS0Miss, u.s4Missed, s.sets[kB1].bounds, s.sets[kB1x].bounds, s.sets[kB2].bounds, s.sets[kB3].bounds, s.fdeWhy)
		}
	}
	top("U added real", func(s *fileStat) int { return s.sets[kU].addReal })
	top("U added look-alike", func(s *fileStat) int { return s.sets[kU].addLook })
	top("U lost", func(s *fileStat) int { return s.sets[kU].lostReal + s.sets[kU].lostLook })
	top("shape-4 odd", func(s *fileStat) int { return s.s4Odd })
	top("shape-4 odd missed by S0", func(s *fileStat) int { return s.s4OddS0Miss })
	for k, n := range setNames {
		fmt.Printf("\n== %s look-alike samples (of %d)\n", n, sampleSeen[k])
		for _, s := range samples[k] {
			fmt.Printf("%s off %#x va %#x [%s] %s  %s\n", s.file, s.off, s.va, s.sec, s.why, s.bytes)
		}
		fmt.Printf("== %s lost samples\n", n)
		for _, s := range lostSample[k] {
			fmt.Printf("%s off %#x va %#x [%s] %s  %s\n", s.file, s.off, s.va, s.sec, s.why, s.bytes)
		}
	}
	fmt.Printf("\n== shape-4 odd samples\n")
	for _, s := range s4Samples {
		fmt.Println(s)
	}
	fmt.Printf("\n== FDE table problems\n")
	for _, s := range stats {
		if s.fdeWhy != "" && s.fdeWhy != "no eh_frame_hdr" {
			fmt.Printf("%s: %s\n", s.name, s.fdeWhy)
		}
	}
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	fmt.Fprintf(w, "\n== per file (S0, then per set bounds/addReal/addLook/lostReal/lostLook, shape-4 odd/S0miss/notReal)\n")
	for _, s := range stats {
		fmt.Fprintf(w, "%s lazy=%v text=%d S0=%d", s.name, s.lazy, s.text, s.s0)
		for k, n := range setNames {
			x := s.sets[k]
			fmt.Fprintf(w, " %s=%d/%d/%d/%d/%d", n, x.bounds, x.addReal, x.addLook, x.lostReal, x.lostLook)
		}
		fmt.Fprintf(w, " s4=%d/%d/%d\n", s.s4Odd, s.s4OddS0Miss, s.s4OddNotReal)
	}
}
