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

// Command gsbench writes the C header of the ADR 0086 veneer microbenchmark
// (tools/windows/gsbench): guest code with %gs accesses, and the veneers the
// winstub planner (gsplan, %gs prefix) builds for each site, for a 5-byte (near)
// and a 7-byte (far) jump. Measurement only.
//
//	gsbench -o gen.h
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"strings"

	"gvisor.dev/gvisor/tools/windows/gssize/gsplan"
)

// Guest %gs offsets. They lie in the TEB's TlsSlots (0x1480..0x1680) so that the same
// code runs natively (%gs = the TEB) and through veneers (the guest's base is a
// fake Thread block); the veneers' own slots are TlsSlots[1] and [2] (stubasm).
const (
	offLoad  = 0x15d8 // `mov %gs:0xd8,%rax` in the ADR: the offset is a disp32 either way
	offStore = 0x15a8
	offCmp   = 0x1524
	offCall  = 0x1600 // + 8*k
	valLoad  = 7
)

type asm struct {
	b    []byte
	done []int // rel32 fields to point at the epilogue
}

func (a *asm) raw(b ...byte) { a.b = append(a.b, b...) }
func (a *asm) u32(v uint32)  { a.b = binary.LittleEndian.AppendUint32(a.b, v) }

func (a *asm) load(off uint32)  { a.raw(0x65, 0x48, 0x8b, 0x04, 0x25); a.u32(off) }
func (a *asm) store(off uint32) { a.raw(0x65, 0x48, 0x89, 0x04, 0x25); a.u32(off) }
func (a *asm) call(off uint32)  { a.raw(0x65, 0xff, 0x14, 0x25); a.u32(off) }
func (a *asm) cmpJne(off uint32) {
	a.raw(0x65, 0x83, 0x3c, 0x25)
	a.u32(off)
	a.raw(0x00, 0x0f, 0x85)
	a.done = append(a.done, len(a.b))
	a.u32(0)
}

// short: `mov %gs:(%rbx),%rcx; add %rcx,%rax`, a site that needs a window.
func (a *asm) short() { a.raw(0x65, 0x48, 0x8b, 0x0b, 0x48, 0x01, 0xc8) }

// filler: n ordinary instructions on r8..r11 (no memory, no rax/rbx/rcx/rsi/rdi).
func (a *asm) filler(n int) {
	ops := [][]byte{
		{0x49, 0x83, 0xc0, 0x01}, // add $1,%r8
		{0x4d, 0x31, 0xca},       // xor %r9,%r10
		{0x4d, 0x8d, 0x5b, 0x08}, // lea 8(%r11),%r11
		{0x49, 0x83, 0xea, 0x03}, // sub $3,%r10
		{0x4d, 0x21, 0xd9},       // and %r11,%r9
		{0x49, 0xd1, 0xe0},       // shl $1,%r8
		{0x49, 0x83, 0xca, 0x02}, // or $2,%r10
		{0x4d, 0x01, 0xcb},       // add %r9,%r11
	}
	for i := 0; i < n; i++ {
		a.raw(ops[i%len(ops)]...)
	}
}

func (a *asm) align() {
	for len(a.b)%16 != 0 {
		a.raw(0x90)
	}
}

type slot struct{ guest, blob uint32 }

type scenario struct {
	name   string
	code   []byte
	slots  []slot
	rbx    uint64
	iters  uint64
	opsPer uint32
}

// build wraps body in the entry (rcx = iterations, rdx = rbx) and the loop, then
// appends the functions funcs makes; it returns their offsets.
func build(name string, iters uint64, opsPer uint32, body func(a *asm), funcs func(a *asm) []slot) scenario {
	a := &asm{}
	a.raw(0x41, 0x57)       // push %r15
	a.raw(0x53)             // push %rbx
	a.raw(0x49, 0x89, 0xcf) // mov %rcx,%r15
	a.raw(0x48, 0x89, 0xd3) // mov %rdx,%rbx
	a.raw(0x31, 0xc0)       // xor %eax,%eax
	top := len(a.b)
	body(a)
	a.raw(0x49, 0xff, 0xcf, 0x0f, 0x85) // dec %r15; jnz top
	a.u32(uint32(int32(top - (len(a.b) + 4))))
	done := len(a.b)
	for _, f := range a.done {
		binary.LittleEndian.PutUint32(a.b[f:], uint32(int32(done-(f+4))))
	}
	a.raw(0x5b, 0x41, 0x5f, 0xc3) // pop %rbx; pop %r15; ret
	a.align()
	var sl []slot
	if funcs != nil {
		sl = funcs(a)
	}
	return scenario{name: name, code: a.b, slots: sl, rbx: offLoad, iters: iters, opsPer: opsPer}
}

func repeat(n int, f func(a *asm)) func(a *asm) {
	return func(a *asm) {
		for i := 0; i < n; i++ {
			f(a)
		}
	}
}

func scenarios() []scenario {
	const per = 8
	var out []scenario
	out = append(out,
		build("load", 10_000_000, per, repeat(per, func(a *asm) { a.load(offLoad) }), nil),
		build("store", 10_000_000, per, repeat(per, func(a *asm) { a.store(offStore) }), nil),
		build("cmpjne", 10_000_000, per, repeat(per, func(a *asm) { a.cmpJne(offCmp) }), nil),
		build("window", 10_000_000, per, repeat(per, func(a *asm) { a.short() }), nil),
	)
	for d := 1; d <= 8; d++ {
		d := d
		out = append(out, build(fmt.Sprintf("call%d", d), 10_000_000, uint32(d),
			func(a *asm) { a.call(offCall + 8*uint32(d)) },
			func(a *asm) []slot {
				var sl []slot
				for j := 1; j <= d; j++ {
					sl = append(sl, slot{offCall + 8*uint32(j), uint32(len(a.b))})
					if j > 1 {
						a.call(offCall + 8*uint32(j-1))
					}
					a.raw(0xc3)
					a.align()
				}
				return sl
			}))
	}
	// ART's mix over 753,401 sites: 520,233 call, 107,955 cmp/test/arith, 98,277 load,
	// 25,408 store; here 69/14/13/4 per 100, each followed by 13 ordinary instructions.
	var kinds []byte
	for i := 0; i < 69; i++ {
		kinds = append(kinds, 'c')
	}
	for i := 0; i < 14; i++ {
		kinds = append(kinds, 'k')
	}
	for i := 0; i < 13; i++ {
		kinds = append(kinds, 'l')
	}
	for i := 0; i < 4; i++ {
		kinds = append(kinds, 's')
	}
	rng := rand.New(rand.NewSource(1))
	rng.Shuffle(len(kinds), func(i, j int) { kinds[i], kinds[j] = kinds[j], kinds[i] })
	slots := make([]int, len(kinds))
	for i := range slots {
		slots[i] = rng.Intn(16)
	}
	out = append(out, build("mixed", 1_500_000, 100,
		func(a *asm) {
			for i, k := range kinds {
				switch k {
				case 'c':
					a.call(offCall + 8*uint32(slots[i]))
				case 'k':
					a.cmpJne(offCmp)
				case 'l':
					a.load(offLoad)
				case 's':
					a.store(offStore)
				}
				a.filler(13)
			}
		},
		func(a *asm) []slot {
			var leaf [4]uint32
			for i := range leaf {
				leaf[i] = uint32(len(a.b))
				a.raw(0xc3)
				a.align()
			}
			var sl []slot
			for k := 0; k < 16; k++ {
				sl = append(sl, slot{offCall + 8*uint32(k), leaf[k%4]})
			}
			return sl
		}))
	// The same mix without the ordinary instructions between sites.
	out = append(out, build("mixed0", 3_000_000, 100,
		func(a *asm) {
			for i, k := range kinds {
				switch k {
				case 'c':
					a.call(offCall + 8*uint32(slots[i]))
				case 'k':
					a.cmpJne(offCmp)
				case 'l':
					a.load(offLoad)
				case 's':
					a.store(offStore)
				}
			}
		},
		func(a *asm) []slot {
			var leaf [4]uint32
			for i := range leaf {
				leaf[i] = uint32(len(a.b))
				a.raw(0xc3)
				a.align()
			}
			var sl []slot
			for k := 0; k < 16; k++ {
				sl = append(sl, slot{offCall + 8*uint32(k), leaf[k%4]})
			}
			return sl
		}))
	return out
}

func cbytes(sb *strings.Builder, name string, b []byte) {
	fmt.Fprintf(sb, "static const uint8_t %s[] = {", name)
	if len(b) == 0 {
		b = []byte{0}
	}
	for i, x := range b {
		if i%24 == 0 {
			sb.WriteString("\n ")
		}
		fmt.Fprintf(sb, " %d,", x)
	}
	sb.WriteString("\n};\n")
}

func variant(sb *strings.Builder, pre string, code []byte, minLen int) {
	ps := gsplan.Patches(code, minLen)
	var ven []byte
	var abs []uint32
	var tab strings.Builder
	kinds := [gsplan.NKinds]int{}
	bad := 0
	for _, p := range ps {
		kinds[p.Kind]++
		if p.Kind == gsplan.KNone || p.Refused {
			bad++
			continue
		}
		for len(ven)%16 != 0 {
			ven = append(ven, 0xcc)
		}
		fmt.Fprintf(&tab, "  {%d, %d, %d, %d, %d, %d},\n", p.W0, p.WLen, len(ven), len(abs), len(p.Abs), len(p.Veneer))
		for _, o := range p.Abs {
			abs = append(abs, uint32(len(ven))+o)
		}
		ven = append(ven, p.Veneer...)
	}
	cbytes(sb, pre+"_ven", ven)
	fmt.Fprintf(sb, "static const uint32_t %s_abs[] = {", pre)
	for _, o := range abs {
		fmt.Fprintf(sb, "%d,", o)
	}
	sb.WriteString("0};\n")
	fmt.Fprintf(sb, "static const patch_t %s_p[] = {\n%s  {0,0,0,0,0,0}};\n", pre, tab.String())
	fmt.Fprintf(sb, "static const variant_t %s = {%s_p, %d, %s_ven, %d, %s_abs, %d, {%d,%d,%d,%d}, %d};\n",
		pre, pre, len(ps)-bad, pre, len(ven), pre, len(abs), kinds[0], kinds[1], kinds[2], kinds[3], bad)
}

func main() {
	out := flag.String("o", "gen.h", "output header")
	flag.Parse()
	var sb strings.Builder
	sb.WriteString(`/* Generated by tools/windows/gssize/gsbench. */
#include <stdint.h>
typedef struct { uint32_t w0, wlen, ven_off, abs_start, abs_n, ven_len; } patch_t;
typedef struct {
  const patch_t *p; uint32_t np;
  const uint8_t *ven; uint32_t ven_len;
  const uint32_t *abs; uint32_t abs_len;
  uint32_t kinds[4]; /* direct, window, pinned, none */
  uint32_t bad;      /* sites with no window or no veneer */
} variant_t;
typedef struct { uint32_t guest, blob; } slot_t;
typedef struct {
  const char *name; const uint8_t *code; uint32_t code_len;
  const slot_t *slots; uint32_t nslots;
  uint64_t rbx, iters; uint32_t ops_per_iter;
  const variant_t *near_v, *far_v;
} scen_t;
#define GS_LOAD_OFF 0x15d8
#define GS_LOAD_VAL 7
`)
	sc := scenarios()
	for i, s := range sc {
		pre := fmt.Sprintf("s%d", i)
		cbytes(&sb, pre+"_code", s.code)
		fmt.Fprintf(&sb, "static const slot_t %s_slots[] = {", pre)
		for _, x := range s.slots {
			fmt.Fprintf(&sb, "{%d,%d},", x.guest, x.blob)
		}
		sb.WriteString("{0,0}};\n")
		variant(&sb, pre+"_near", s.code, 5)
		variant(&sb, pre+"_far", s.code, 7)
	}
	sb.WriteString("static const scen_t g_scen[] = {\n")
	for i, s := range sc {
		pre := fmt.Sprintf("s%d", i)
		fmt.Fprintf(&sb, "  {\"%s\", %s_code, %d, %s_slots, %d, %d, %d, %d, &%s_near, &%s_far},\n",
			s.name, pre, len(s.code), pre, len(s.slots), s.rbx, s.iters, s.opsPer, pre, pre)
	}
	fmt.Fprintf(&sb, "};\n#define NSCEN %d\n", len(sc))
	if err := os.WriteFile(*out, []byte(sb.String()), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
