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

// Command gssize sizes ADR 0086 option 1 (rewrite the guest's %gs sites like the
// %fs ones): it runs the winstub planner, with the 0x65 prefix, over the
// executable segments of ELF files (or, with -raw, over raw code) and counts the
// sites by window kind, the veneer bytes, the pinned slots and the 4 KiB pages
// holding sites.
//
//	gssize [-json out.json] [-shapes N] [-raw] file...
package main

import (
	"bytes"
	"debug/elf"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"gvisor.dev/gvisor/tools/windows/gssize/gsplan"
)

// Counts is the result for one file (or a total).
type Counts struct {
	File      string
	Text      int // bytes of executable segments
	TextPages int // 4 KiB pages they cover
	Pages65   int // of those, pages with a 0x65 byte (a prefilter would scan them)
	SitePages int // pages holding a site
	Sites     int
	Bad       int // unsupported encoding
	CallJmp   int // call/jmp *%gs:mem sites
	// Kinds, by gsplan.KDirect, KWindow, KPinned, KNone.
	Near, Far [gsplan.NKinds]int
	NoVenNear int // windows the veneer builder refused (counted in the kinds above)
	NoVenFar  int
	VenNear   int64 // bytes of the veneers built
	VenFar    int64
	// Pinned slots the far (7-byte) windows need, by offset under the jump.
	FarPin4, FarPin5   int
	NearPin4, NearPin5 int
}

func (c *Counts) add(o *Counts) {
	c.Text += o.Text
	c.TextPages += o.TextPages
	c.Pages65 += o.Pages65
	c.SitePages += o.SitePages
	c.Sites += o.Sites
	c.Bad += o.Bad
	c.CallJmp += o.CallJmp
	for i := range c.Near {
		c.Near[i] += o.Near[i]
		c.Far[i] += o.Far[i]
	}
	c.NoVenNear += o.NoVenNear
	c.NoVenFar += o.NoVenFar
	c.VenNear += o.VenNear
	c.VenFar += o.VenFar
	c.FarPin4 += o.FarPin4
	c.FarPin5 += o.FarPin5
	c.NearPin4 += o.NearPin4
	c.NearPin5 += o.NearPin5
}

type shapeKey struct{ shape, kind string }

var (
	shapes    = map[shapeKey]int{} // own bytes of sites with no far window
	nbShapes  = map[string]int{}   // neighbourhood of sites with no far window
	allShapes = map[string]int{}   // own bytes of all sites
	exampleOf = map[string]string{}
)

func analyze(name string, code []byte, base uint64, c *Counts) {
	c.Text += len(code)
	first, last := base/4096, (base+uint64(len(code))+4095)/4096
	c.TextPages += int(last - first)
	for pg := first; pg < last; pg++ {
		lo, hi := int64(pg*4096)-int64(base), int64(pg*4096+4096)-int64(base)
		lo, hi = max(lo, 0), min(hi, int64(len(code)))
		if bytes.IndexByte(code[lo:hi], 0x65) >= 0 {
			c.Pages65++
		}
	}
	pages := map[uint64]bool{}
	for _, s := range gsplan.Analyze(code) {
		c.Sites++
		pages[(base+uint64(s.Off))/4096] = true
		allShapes[s.Shape]++
		if s.Bad {
			c.Bad++
		}
		if s.CallJmp {
			c.CallJmp++
		}
		c.Near[s.Near.Kind]++
		c.Far[s.Far.Kind]++
		if s.Near.NoVen {
			c.NoVenNear++
		}
		if s.Far.NoVen {
			c.NoVenFar++
		}
		c.VenNear += int64(s.Near.Veneer)
		c.VenFar += int64(s.Far.Veneer)
		if s.Far.Kind == gsplan.KPinned {
			if s.Far.Pins&gsplan.PinAt4 != 0 {
				c.FarPin4++
			}
			if s.Far.Pins&gsplan.PinAt5 != 0 {
				c.FarPin5++
			}
		}
		if s.Near.Kind == gsplan.KPinned {
			if s.Near.Pins&gsplan.PinAt4 != 0 {
				c.NearPin4++
			}
			if s.Near.Pins&gsplan.PinAt5 != 0 {
				c.NearPin5++
			}
		}
		if s.Far.Kind == gsplan.KNone {
			why := "none"
			if s.Bad {
				why = "unsupported"
			} else if s.Far.NoVen {
				why = "noveneer"
			}
			shapes[shapeKey{s.Shape, why}]++
			nbShapes[why+" "+s.Neighbours]++
			if _, ok := exampleOf[s.Shape]; !ok {
				exampleOf[s.Shape] = fmt.Sprintf("%s+%#x % x", name, base+uint64(s.Off), code[s.Off:s.Off+s.Len])
			}
		}
		if s.Far.Kind != gsplan.KNone && s.Far.NoVen {
			shapes[shapeKey{s.Shape, "noveneer"}]++
		}
	}
	c.SitePages += len(pages)
}

func scanELF(path string) (*Counts, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if f.Machine != elf.EM_X86_64 {
		return nil, fmt.Errorf("not x86-64")
	}
	c := &Counts{File: path}
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD || p.Flags&elf.PF_X == 0 {
			continue
		}
		b := make([]byte, p.Filesz)
		if _, err := p.ReadAt(b, 0); err != nil {
			return nil, err
		}
		analyze(path, b, p.Vaddr, c)
	}
	return c, nil
}

func main() {
	jsonOut := flag.String("json", "", "write the per-file counts here")
	nShapes := flag.Int("shapes", 10, "shapes to list")
	raw := flag.Bool("raw", false, "files are raw code, not ELF")
	flag.Parse()
	var all []*Counts
	tot := &Counts{File: "TOTAL"}
	for _, path := range flag.Args() {
		var c *Counts
		var err error
		if *raw {
			var b []byte
			if b, err = os.ReadFile(path); err == nil {
				c = &Counts{File: path}
				analyze(path, b, 0, c)
			}
		} else {
			c, err = scanELF(path)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", path, err)
			continue
		}
		all = append(all, c)
		tot.add(c)
		line(c)
	}
	line(tot)
	if *jsonOut != "" {
		b, _ := json.Marshal(all)
		os.WriteFile(*jsonOut, b, 0o644)
	}
	fmt.Printf("\nfar (7-byte jump) sites with no window or no veneer: %d of %d (%.4f%%); near: %d\n", tot.Far[gsplan.KNone]+tot.NoVenFar, tot.Sites, pct(tot.Far[gsplan.KNone]+tot.NoVenFar, tot.Sites), tot.Near[gsplan.KNone])
	fmt.Printf("\ntop %d byte patterns of sites without a far window (disp masked: dN displacement bytes, iN immediate bytes):\n", *nShapes)
	type kv struct {
		k string
		v int
	}
	var l []kv
	for k, v := range shapes {
		l = append(l, kv{k.kind + ": " + k.shape, v})
	}
	sort.Slice(l, func(i, j int) bool { return l[i].v > l[j].v || l[i].v == l[j].v && l[i].k < l[j].k })
	for i, e := range l {
		if i >= *nShapes {
			break
		}
		fmt.Printf("  %8d  %s\n", e.v, e.k)
	}
	fmt.Printf("\ntop %d neighbourhoods of sites without a far window (op/len cls flags; * the site):\n", *nShapes)
	l = nil
	for k, v := range nbShapes {
		l = append(l, kv{k, v})
	}
	sort.Slice(l, func(i, j int) bool { return l[i].v > l[j].v || l[i].v == l[j].v && l[i].k < l[j].k })
	for i, e := range l {
		if i >= *nShapes {
			break
		}
		fmt.Printf("  %8d  %s\n", e.v, strings.TrimSpace(e.k))
	}
	fmt.Printf("\ntop %d byte patterns of all sites:\n", *nShapes)
	l = nil
	for k, v := range allShapes {
		l = append(l, kv{k, v})
	}
	sort.Slice(l, func(i, j int) bool { return l[i].v > l[j].v || l[i].v == l[j].v && l[i].k < l[j].k })
	for i, e := range l {
		if i >= *nShapes {
			break
		}
		fmt.Printf("  %8d  %s\n", e.v, e.k)
	}
	fmt.Printf("\nexamples of no-window shapes:\n")
	n := 0
	var sl []kv
	for k, v := range shapes {
		sl = append(sl, kv{k.shape, v})
	}
	sort.Slice(sl, func(i, j int) bool { return sl[i].v > sl[j].v || sl[i].v == sl[j].v && sl[i].k < sl[j].k })
	for _, e := range sl {
		if n++; n > *nShapes {
			break
		}
		fmt.Printf("  %8d  %s  e.g. %s\n", e.v, e.k, exampleOf[e.k])
	}
}

func pct(a, b int) float64 { return 100 * float64(a) / float64(max(b, 1)) }

func line(c *Counts) {
	name := c.File
	if len(name) > 52 {
		name = "..." + name[len(name)-49:]
	}
	fmt.Printf("%-52s text=%d pg=%d pg65=%d sitepg=%d sites=%d bad=%d calljmp=%d | near D/W/P/N=%d/%d/%d/%d ven=%d | far D/W/P/N=%d/%d/%d/%d ven=%d pin4=%d pin5=%d noven=%d/%d\n",
		name, c.Text, c.TextPages, c.Pages65, c.SitePages, c.Sites, c.Bad, c.CallJmp,
		c.Near[0], c.Near[1], c.Near[2], c.Near[3], c.VenNear,
		c.Far[0], c.Far[1], c.Far[2], c.Far[3], c.VenFar, c.FarPin4, c.FarPin5, c.NoVenNear, c.NoVenFar)
}
