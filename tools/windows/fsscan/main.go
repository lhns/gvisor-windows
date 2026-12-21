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

// Command fsscan counts the %fs-prefixed instructions of ELF binaries by how the
// winstub platform's rewrite mode (ADR 0020) can patch them: Direct (the
// instruction is long enough for a jump), Window (a window of neighbouring
// instructions is), None (it falls back to the debugger, ~100 us per execution).
// "near" assumes the veneers are within rel32 reach (5-byte jump), "far" needs a
// 7-byte jump (code above 2 GiB, e.g. shared libraries). -P counts the None ones
// a 7-byte window through a pinned slot reaches (ADR 0026); they are not in -N.
//
//	fsscan file...
//	fsscan -targets file...
//	fsscan -audit file objdump-output.txt
//	fsscan -none minlen file...
//
// -none lists the %fs instructions without a window of minlen bytes, with the
// instructions around them (see winstub.FSUnpatchable).
//
// -audit compares the decoder's instruction boundaries and %fs instructions with
// those of objdump -d (its output is in the file).
//
// With -targets it looks for jump tables in the data of each file (runs of 8-byte,
// absolute 4-byte or table-relative 4-byte entries that point at instruction starts)
// and counts the %fs windows whose inside is the target of one: a jump there lands in
// the middle of a patch window, which the scan of the text cannot see.
package main

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"gvisor.dev/gvisor/pkg/sentry/mm/elfdata"
	"gvisor.dev/gvisor/pkg/sentry/platform/winstub"
)

func main() {
	if len(os.Args) == 4 && os.Args[1] == "-audit" {
		if err := audit(os.Args[2], os.Args[3]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 2 && os.Args[1] == "-dumpwin" {
		seen := map[string]bool{}
		for _, f := range os.Args[2:] {
			if err := dumpWindows(f, seen); err != nil {
				fmt.Fprintf(os.Stderr, "%s: %v\n", f, err)
			}
		}
		return
	}
	if len(os.Args) > 3 && (os.Args[1] == "-none" || os.Args[1] == "-nonenative") {
		minLen, _ := strconv.Atoi(os.Args[2])
		for _, f := range os.Args[3:] {
			if err := none(f, minLen, os.Args[1] == "-nonenative"); err != nil {
				fmt.Fprintf(os.Stderr, "%s: %v\n", f, err)
			}
		}
		return
	}
	if len(os.Args) > 2 && os.Args[1] == "-fastcov" {
		// -fastcov FILE...: how much of the executable text a conservative length
		// decoder would cover (ADR 0068), and why the rest falls back.
		for _, path := range os.Args[2:] {
			f, err := elf.Open(path)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				continue
			}
			var n, fast, by, fby int
			why := map[string]int{}
			for _, p := range f.Progs {
				if p.Type != elf.PT_LOAD || p.Flags&elf.PF_X == 0 {
					continue
				}
				b := make([]byte, p.Filesz)
				if _, err := p.ReadAt(b, 0); err != nil {
					continue
				}
				a, c, d, e, w := winstub.FastCoverage(b)
				n, fast, by, fby = n+a, fast+c, by+d, fby+e
				for k, v := range w {
					why[k] += v
				}
			}
			f.Close()
			fmt.Printf("FASTCOV %s: %d of %d instructions (%.1f%%), %.1f%% of bytes; fallbacks %v\n", path, fast, n, 100*float64(fast)/float64(max(n, 1)), 100*float64(fby)/float64(max(by, 1)), why)
		}
		return
	}
	if len(os.Args) > 2 && os.Args[1] == "-nofs" {
		// -nofs FILE...: how much text the sound pre-filter would skip (no 0x64 byte and
		// no 0f 05 pair): per executable segment and per 4 KiB page (lazy text).
		for _, path := range os.Args[2:] {
			f, err := elf.Open(path)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				continue
			}
			segs, segSkip, pages, pageSkip := 0, 0, 0, 0
			skip := func(b []byte) bool { return bytes.IndexByte(b, 0x64) < 0 && !bytes.Contains(b, []byte{0x0f, 0x05}) }
			for _, p := range f.Progs {
				if p.Type != elf.PT_LOAD || p.Flags&elf.PF_X == 0 {
					continue
				}
				b := make([]byte, p.Filesz)
				if _, err := p.ReadAt(b, 0); err != nil {
					continue
				}
				segs++
				if skip(b) {
					segSkip++
				}
				for o := 0; o < len(b); o += 4096 {
					pages++
					if skip(b[o:min(len(b), o+4096)]) {
						pageSkip++
					}
				}
			}
			f.Close()
			fmt.Printf("NOFS %s: %d of %d segments, %d of %d pages would be skipped\n", path, segSkip, segs, pageSkip, pages)
		}
		return
	}
	if len(os.Args) > 2 && os.Args[1] == "-plan" {
		// -plan HEX...: the %fs sites of each code snippet (hex bytes) without a window
		// of 7 and of 5 bytes, with their neighbourhood (T: branch target, F: cannot
		// fault, R: re-executable, P: precise, B: rolls back).
		for _, h := range os.Args[2:] {
			b, err := hex.DecodeString(strings.ReplaceAll(h, " ", ""))
			if err != nil {
				fmt.Fprintf(os.Stderr, "%s: %v\n", h, err)
				continue
			}
			for _, minLen := range []int{7, 5} {
				offs, desc := winstub.FSUnpatchable(b, minLen)
				fmt.Printf("%s: %d sites without a window of %d bytes\n", h, len(offs), minLen)
				for i, o := range offs {
					fmt.Printf("  +%#x%s\n", o, desc[i])
				}
			}
		}
		return
	}
	if len(os.Args) > 3 && os.Args[1] == "-padding" {
		// -padding FILE PAGEOFF...: nop padding a 2-byte jmp from the %fs sites at
		// those page offsets can reach (FSPaddingNear).
		var offs []uint64
		for _, a := range os.Args[3:] {
			v, _ := strconv.ParseUint(strings.TrimPrefix(a, "0x"), 16, 64)
			offs = append(offs, v)
		}
		f, err := elf.Open(os.Args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return
		}
		fdeStarts := map[uint64]bool{}
		if of, err := os.Open(os.Args[2]); err == nil {
			if st, err := of.Stat(); err == nil {
				for _, r := range elfdata.FDERanges(of, st.Size()) {
					fdeStarts[r.Start] = true
				}
			}
			of.Close()
		}
		for _, p := range f.Progs {
			if p.Type != elf.PT_LOAD || p.Flags&elf.PF_X == 0 {
				continue
			}
			b := make([]byte, p.Filesz)
			if _, err := p.ReadAt(b, 0); err == nil {
				for _, l := range winstub.FSPaddingNear(b, p.Vaddr, offs, func(off int) bool {
					_, ok := fdeStarts[p.Off+uint64(off)]
					return ok
				}) {
					fmt.Println(l)
				}
			}
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "-targets" {
		for _, f := range os.Args[2:] {
			if err := targets(f); err != nil {
				fmt.Fprintf(os.Stderr, "%s: %v\n", f, err)
			}
		}
		return
	}
	var tot winstub.FSReport
	var textBytes int
	fmt.Printf("%-44s %9s %7s | %6s %7s %6s | %6s %7s %6s | %6s %5s | %6s %6s | %6s %5s %7s %6s\n", "file", "text", "%fs", "near-D", "near-W", "near-N", "far-D", "far-W", "far-N", "unsupp", "rip", "near-P", "far-P", "native", "ie", "relaxed", "got")
	for _, f := range os.Args[1:] {
		r, n, err := scanFile(f)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", f, err)
			continue
		}
		line(f, r, n)
		tot.Total += r.Total
		tot.Unsupp += r.Unsupp
		tot.Rip += r.Rip
		tot.Near.Direct += r.Near.Direct
		tot.Near.Window += r.Near.Window
		tot.Near.None += r.Near.None
		tot.Far.Direct += r.Far.Direct
		tot.Far.Window += r.Far.Window
		tot.Far.None += r.Far.None
		tot.Near.Pin += r.Near.Pin
		tot.Far.Pin += r.Far.Pin
		tot.Native += r.Native
		tot.IE += r.IE
		tot.Relaxed += r.Relaxed
		tot.GOT += r.GOT
		textBytes += n
	}
	line("TOTAL", tot, textBytes)
}

func line(name string, r winstub.FSReport, text int) {
	if len(name) > 44 {
		name = "..." + name[len(name)-41:]
	}
	fmt.Printf("%-44s %9d %7d | %6d %7d %6d | %6d %7d %6d | %6d %5d | %6d %6d | %6d %5d %7d %6d\n", name, text, r.Total,
		r.Near.Direct, r.Near.Window, r.Near.None, r.Far.Direct, r.Far.Window, r.Far.None, r.Unsupp, r.Rip, r.Near.Pin, r.Far.Pin, r.Native, r.IE, r.Relaxed, r.GOT)
}

// scanFile scans the executable segments of an ELF file.
func scanFile(path string) (winstub.FSReport, int, error) {
	var rep winstub.FSReport
	f, err := elf.Open(path)
	if err != nil {
		return rep, 0, err
	}
	defer f.Close()
	// The GOT slots with a static TLS offset, in the frame of file offsets.
	var slots []uint64
	if of, err := os.Open(path); err == nil {
		if st, err := of.Stat(); err == nil {
			slots = elfdata.TLSSlots(of, st.Size())
		}
		of.Close()
	}
	n := 0
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD || p.Flags&elf.PF_X == 0 {
			continue
		}
		b := make([]byte, p.Filesz)
		if _, err := p.ReadAt(b, 0); err != nil {
			return rep, n, err
		}
		r := winstub.ScanFSTLS(b, p.Off, slots)
		rep.Total += r.Total
		rep.Unsupp += r.Unsupp
		rep.Rip += r.Rip
		rep.Near.Direct += r.Near.Direct
		rep.Near.Window += r.Near.Window
		rep.Near.None += r.Near.None
		rep.Far.Direct += r.Far.Direct
		rep.Far.Window += r.Far.Window
		rep.Far.None += r.Far.None
		rep.Near.Pin += r.Near.Pin
		rep.Far.Pin += r.Far.Pin
		rep.Native += r.Native
		rep.IE += r.IE
		rep.Relaxed += r.Relaxed
		rep.GOT += r.GOT
		n += len(b)
	}
	return rep, n, nil
}

// targets reports, for one ELF file, the %fs windows (near: 5-byte jump, far:
// 7-byte jump) whose interior instruction starts are jump table targets.
func targets(path string) error {
	f, err := elf.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	type seg struct {
		v uint64
		b []byte
	}
	var text, data []seg
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD {
			continue
		}
		b := make([]byte, p.Filesz)
		if _, err := p.ReadAt(b, 0); err != nil {
			return err
		}
		if p.Flags&elf.PF_X != 0 {
			text = append(text, seg{p.Vaddr, b})
		} else {
			data = append(data, seg{p.Vaddr, b})
		}
	}
	isStart := map[uint64]bool{}
	var lo, hi uint64 = ^uint64(0), 0
	type win struct {
		w    winstub.FSWindow
		base uint64
	}
	var wins [2][]win
	for _, t := range text {
		lo, hi = min(lo, t.v), max(hi, t.v+uint64(len(t.b)))
		for j, minLen := range []int{5, 7} {
			ws, starts := winstub.FSWindows(t.b, minLen)
			if j == 0 {
				for _, o := range starts {
					isStart[t.v+uint64(o)] = true
				}
			}
			for _, w := range ws {
				wins[j] = append(wins[j], win{w, t.v})
			}
		}
	}
	tgt := map[uint64]bool{}
	in := func(a uint64) bool { return a >= lo && a < hi && isStart[a] }
	for _, d := range data {
		b := d.b
		for q := 0; q+8 <= len(b); q += 8 {
			if v := binary.LittleEndian.Uint64(b[q:]); in(v) {
				tgt[v] = true
			}
		}
		for q := 0; q+12 <= len(b); q += 4 {
			// absolute 32-bit entries
			if in(uint64(binary.LittleEndian.Uint32(b[q:]))) && in(uint64(binary.LittleEndian.Uint32(b[q+4:]))) && in(uint64(binary.LittleEndian.Uint32(b[q+8:]))) {
				for k := q; k+4 <= len(b); k += 4 {
					v := uint64(binary.LittleEndian.Uint32(b[k:]))
					if !in(v) {
						break
					}
					tgt[v] = true
				}
			}
			// entries relative to the start of the table
			base := d.v + uint64(q)
			ok := true
			for k := 0; k < 3 && ok; k++ {
				ok = in(base + uint64(int64(int32(binary.LittleEndian.Uint32(b[q+4*k:])))))
			}
			if ok {
				for k := q; k+4 <= len(b); k += 4 {
					v := base + uint64(int64(int32(binary.LittleEndian.Uint32(b[k:]))))
					if !in(v) {
						break
					}
					tgt[v] = true
				}
			}
		}
	}
	for j, name := range []string{"near (5-byte jump)", "far (7-byte jump)"} {
		hits, inside := 0, 0
		for _, w := range wins[j] {
			hit := false
			for _, o := range w.w.Insn[1:] {
				a := w.base + uint64(o)
				if tgt[a] {
					hit = true
					if hits < 8 {
						fmt.Printf("  %s: window %#x-%#x entered at %#x\n", name, w.base+uint64(w.w.Lo), w.base+uint64(w.w.Hi), a)
					}
				}
			}
			if hit {
				hits++
			}
			if len(w.w.Insn) > 1 {
				inside++
			}
		}
		fmt.Printf("%s: %s: %d windows, %d with a jump table target in the middle (%d jump table targets in all)\n", path, name, len(wins[j]), hits, len(tgt))
	}
	return nil
}

// audit compares the decoder with objdump (its disassembly in disFile) for the
// executable segments of one file: instruction boundaries, %fs instructions, and the
// instructions where the two stop agreeing.
func audit(path, disFile string) error {
	f, err := elf.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	dis, err := os.ReadFile(disFile)
	if err != nil {
		return err
	}
	objText := map[uint64]string{} // address -> "bytes-less" text
	objStarts, objFS := map[uint64]bool{}, map[uint64]bool{}
	for _, l := range strings.Split(string(dis), "\n") {
		tab := strings.IndexByte(l, ':')
		if tab < 1 || len(l) < tab+2 || l[tab+1] != '	' {
			continue
		}
		a, err := strconv.ParseUint(strings.TrimSpace(l[:tab]), 16, 64)
		if err != nil {
			continue
		}
		text := strings.TrimSpace(l[tab+1:])
		objText[a] = text
		objStarts[a] = true
		if strings.Contains(text, "%fs:") {
			objFS[a] = true
		}
	}
	ourStarts, ourFS := map[uint64]bool{}, map[uint64]bool{}
	var texts []struct {
		v uint64
		b []byte
	}
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD || p.Flags&elf.PF_X == 0 {
			continue
		}
		b := make([]byte, p.Filesz)
		if _, err := p.ReadAt(b, 0); err != nil {
			return err
		}
		texts = append(texts, struct {
			v uint64
			b []byte
		}{p.Vaddr, b})
		st, fs := winstub.Decoded(b)
		for _, o := range st {
			ourStarts[p.Vaddr+uint64(o)] = true
		}
		for _, o := range fs {
			ourFS[p.Vaddr+uint64(o)] = true
		}
	}
	bytesAtN := func(a, n uint64) string {
		for _, t := range texts {
			if a >= t.v && a < t.v+uint64(len(t.b)) {
				o := a - t.v
				return fmt.Sprintf("% x", t.b[o:min(uint64(len(t.b)), o+n)])
			}
		}
		return ""
	}
	// %fs instructions
	var missed, bogus []uint64
	for a := range objFS {
		if !ourFS[a] {
			missed = append(missed, a)
		}
	}
	for a := range ourFS {
		if !objFS[a] {
			bogus = append(bogus, a)
		}
	}
	sort.Slice(missed, func(i, j int) bool { return missed[i] < missed[j] })
	sort.Slice(bogus, func(i, j int) bool { return bogus[i] < bogus[j] })
	fmt.Printf("%s: %%fs instructions: decoder %d, objdump %d; only objdump (missed) %d, only decoder (bogus) %d\n", path, len(ourFS), len(objFS), len(missed), len(bogus))
	for i, a := range missed {
		if i >= 10 {
			break
		}
		fmt.Printf("  missed %#x: %s  | %s\n", a, bytesAtN(a, 12), objText[a])
	}
	for i, a := range bogus {
		if i >= 10 {
			break
		}
		fmt.Printf("  bogus  %#x: %s\n", a, bytesAtN(a, 12))
	}
	// where the boundaries part: the instruction before the first difference of a stretch is
	// the one the decoder got the length of wrong
	var all []uint64
	for a := range objStarts {
		all = append(all, a)
	}
	for a := range ourStarts {
		if !objStarts[a] {
			all = append(all, a)
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
	type grp struct {
		n  int
		ex []string
	}
	groups := map[string]*grp{}
	last, agree := uint64(0), true
	regions := 0
	for _, a := range all {
		if objStarts[a] == ourStarts[a] {
			agree, last = true, a
			continue
		}
		if agree {
			regions++
			key := objText[last]
			if k := strings.IndexAny(key, " \t"); k > 0 {
				key = key[:k]
			}
			if key == "" {
				key = "(no instruction)"
			}
			g := groups[key]
			if g == nil {
				g = &grp{}
				groups[key] = g
			}
			g.n++
			if len(g.ex) < 2 {
				g.ex = append(g.ex, fmt.Sprintf("%#x %s | %s", last, bytesAtN(last, 10), objText[last]))
			}
		}
		agree = false
	}
	var keys []string
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return groups[keys[i]].n > groups[keys[j]].n })
	fmt.Printf("%s: %d stretches where the instruction boundaries differ; the instruction before each, by mnemonic:\n", path, regions)
	for i, k := range keys {
		if i >= 25 {
			break
		}
		fmt.Printf("  %6d %-14s e.g. %s\n", groups[k].n, k, strings.Join(groups[k].ex, "  ;  "))
	}
	return nil
}

// dumpWindows prints the %fs windows of the executable segments of path as hex bytes
// followed by the offsets of the disp32 of their rip-relative loads (a test replays them).
func dumpWindows(path string, seen map[string]bool) error {
	f, err := elf.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD || p.Flags&elf.PF_X == 0 {
			continue
		}
		b := make([]byte, p.Filesz)
		if _, err := p.ReadAt(b, 0); err != nil {
			return err
		}
		for _, minLen := range []int{5, 7} {
			ws, _ := winstub.FSWindows(b, minLen)
			for _, w := range ws {
				code := append([]byte(nil), b[w.Lo:w.Hi]...)
				var rip []string
				for _, o := range w.Rip {
					for i := 0; i < 4; i++ {
						code[o-w.Lo+i] = 0
					}
					rip = append(rip, strconv.Itoa(o-w.Lo))
				}
				line := fmt.Sprintf("%x %s", code, strings.Join(rip, ","))
				if !seen[line] {
					seen[line] = true
					fmt.Println(line)
				}
			}
		}
	}
	return nil
}

// none lists the %fs sites of path that have no window of minLen bytes.
// With native, only those native mode rewrites (ADR 0058): the ones it runs in the
// debugger.
func none(path string, minLen int, native bool) error {
	f, err := elf.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var slots []uint64
	if native {
		if of, err := os.Open(path); err == nil {
			if st, err := of.Stat(); err == nil {
				slots = elfdata.TLSSlots(of, st.Size())
			}
			of.Close()
		}
	}
	shapes := map[string]int{}
	n := 0
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD || p.Flags&elf.PF_X == 0 {
			continue
		}
		b := make([]byte, p.Filesz)
		if _, err := p.ReadAt(b, 0); err != nil {
			return err
		}
		offs, desc := winstub.FSUnpatchable(b, minLen)
		if native {
			offs, desc = winstub.FSUnpatchableNative(b, p.Off, slots, minLen)
		}
		for i, o := range offs {
			n++
			fmt.Printf("%s %#x % x%s\n", path, p.Vaddr+uint64(o), b[o:min(len(b), o+24)], desc[i])
			// the shape: mnemonics and flags without offsets
			var sh []string
			for _, part := range strings.Split(desc[i], " |")[1:] {
				fs := strings.Fields(part)
				if len(fs) >= 3 {
					sh = append(sh, strings.Join(append([]string{fs[0][:1]}, fs[1:]...), " "))
				}
			}
			shapes[strings.Join(sh, " ; ")]++
		}
	}
	type kv struct {
		k string
		v int
	}
	var all []kv
	for k, v := range shapes {
		all = append(all, kv{k, v})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].v > all[j].v })
	fmt.Printf("%s: %d sites without a window of %d bytes; shapes:\n", path, n, minLen)
	for i, e := range all {
		if i >= 40 {
			break
		}
		fmt.Printf("  %5d  %s\n", e.v, e.k)
	}
	return nil
}
