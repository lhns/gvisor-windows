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

package ebpf

import (
	"encoding/binary"
	"errors"
	"math/rand"
	"sync"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf/ctx"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
)

func TestCPUSlotsTokens(t *testing.T) {
	s := NewCPUSlots(2)
	before := SharedSlotRuns()
	a, sa := s.acquire()
	b, sb := s.acquire()
	if a != 0 || b != 1 || sa || sb {
		t.Fatalf("first two takes: (%d, %v) (%d, %v), want slots 0 and 1, unshared", a, sa, b, sb)
	}
	if SharedSlotRuns() != before {
		t.Errorf("shared counter moved without sharing")
	}

	// All taken: a run shares a slot, never blocks, and is counted.
	c, sc := s.acquire()
	if !sc || c < 0 || c > 1 {
		t.Fatalf("third take: (%d, %v), want a shared slot in 0..1", c, sc)
	}
	if got := SharedSlotRuns() - before; got != 1 {
		t.Errorf("shared counter grew by %d, want 1", got)
	}
	// Returning a shared slot must not free the slot's owner.
	s.release(c, sc)
	d, sd := s.acquire()
	if !sd {
		t.Errorf("a shared release freed slot %d for another run", d)
	}
	s.release(d, sd)

	// The owner returning its token frees the slot, and the lowest free slot
	// is taken first.
	s.release(a, sa)
	e, se := s.acquire()
	if e != 0 || se {
		t.Errorf("after releasing slot 0: (%d, %v)", e, se)
	}
	s.release(e, se)
	s.release(b, sb)
	x, sx := s.acquire()
	y, sy := s.acquire()
	if x != 0 || y != 1 || sx || sy {
		t.Errorf("all free again: (%d, %v) (%d, %v)", x, sx, y, sy)
	}
	s.release(x, sx)
	s.release(y, sy)
}

func TestCPUSlotsSize(t *testing.T) {
	s := NewCPUSlots(0)
	a, sa := s.acquire()
	if a != 0 || sa {
		t.Errorf("a pool of at least one slot: (%d, %v)", a, sa)
	}
	b, sb := s.acquire()
	if b != 0 || !sb {
		t.Errorf("one slot, second take: (%d, %v), want shared slot 0", b, sb)
	}
}

func TestRunUsesTheSlot(t *testing.T) {
	cpu := prog(call(protoCPU), exit())
	if got, err := Run(cpu, nil, nil); err != nil || got != 0 {
		t.Errorf("nil slots: %d, %v, want slot 0", got, err)
	}
	s := NewCPUSlots(4)
	wantRetSlots := func(want uint64) {
		t.Helper()
		got, err := Run(cpu, nil, s)
		if err != nil || got != want {
			t.Errorf("Run = %d, %v, want slot %d", got, err, want)
		}
	}
	wantRetSlots(0)
	held0, sh0 := s.acquire()
	wantRetSlots(1)
	held1, sh1 := s.acquire()
	wantRetSlots(2)
	s.release(held0, sh0)
	wantRetSlots(0)
	s.release(held1, sh1)

	// The token goes back after a run, also after a defect.
	for i := 0; i < 8; i++ {
		if _, err := Run(prog(ja(-5)), nil, s); !errors.Is(err, ErrDefect) {
			t.Fatalf("defect run: %v", err)
		}
	}
	wantRetSlots(0)

	// With every slot held, the run shares one in range and counts it.
	var held []int
	for i := 0; i < 4; i++ {
		slot, shared := s.acquire()
		if shared {
			t.Fatalf("slot %d shared while free ones remain", i)
		}
		held = append(held, slot)
	}
	before := SharedSlotRuns()
	got, err := Run(cpu, nil, s)
	if err != nil || got >= 4 {
		t.Errorf("shared run: %d, %v", got, err)
	}
	if SharedSlotRuns() != before+1 {
		t.Errorf("shared run was not counted")
	}
	for _, slot := range held {
		s.release(slot, false)
	}
	wantRetSlots(0)
}

func TestRunConcurrentSlots(t *testing.T) {
	s := NewCPUSlots(4)
	cpu := prog(call(protoCPU), exit())
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				c := cpu
				if i%7 == g%7 {
					c = prog(ja(-9)) // a defect must give the slot back too
				}
				got, err := Run(c, nil, s)
				if err != nil {
					if !errors.Is(err, ErrDefect) {
						t.Errorf("Run: %v", err)
					}
					continue
				}
				if got >= 4 {
					t.Errorf("slot %d out of range", got)
				}
			}
		}(g)
	}
	wg.Wait()
	for i := 0; i < 4; i++ {
		if slot, shared := s.acquire(); shared || slot != i {
			t.Errorf("after the runs, take %d gave (%d, %v): a token leaked", i, slot, shared)
		}
	}
}

// Fuzzing. Input: flags, then 12 bytes per instruction slot: the raw 8-byte
// instruction and 4 bytes of verifier annotations (see fuzzAux).

func fuzzEncode(flags byte, c *Code) []byte {
	out := []byte{flags}
	for _, i := range c.Insns {
		var b [12]byte
		b[0] = i.Op
		b[1] = i.Dst&0xf | i.Src<<4
		binary.LittleEndian.PutUint16(b[2:], uint16(i.Off))
		binary.LittleEndian.PutUint32(b[4:], uint32(i.Imm))
		if !i.Aux.Seen {
			b[8] |= 1
		}
		b[8] |= uint8(i.Aux.CtxKind) << 1
		b[8] |= i.Aux.CtxShift << 5
		b[9] = uint8(i.Aux.CtxField)
		if i.Aux.Helper != nil {
			b[10] = uint8(i.Aux.Helper.ID)
		}
		b[11] = uint8(i.Aux.MapIdx)
		out = append(out, b[:]...)
	}
	return out
}

func fuzzAux(i *Insn, a []byte) {
	if len(a) < 4 {
		a = append(append([]byte{}, a...), make([]byte, 4-len(a))...)
	}
	i.Aux.Seen = a[0]&1 == 0
	i.Aux.CtxKind = ctx.Kind(a[0] >> 1 & 0xf % 11)
	i.Aux.CtxShift = a[0] >> 5
	i.Aux.CtxField = uint16(a[1] % 24)
	for _, p := range allProtos {
		if uint8(p.ID) == a[2] {
			i.Aux.Helper = p
		}
	}
	i.Aux.MapIdx = uint16(a[3] % 6)
}

func fuzzSeeds() [][]byte {
	var out [][]byte
	data := ctxld(SizeW, 2, 1, 0, fData, ctx.Packet, 0)
	end := ctxld(SizeW, 3, 1, 4, fDataEnd, ctx.PacketEnd, 0)
	for _, c := range []*Code{
		prog(mov64i(0, 1), exit()),
		prog(data, end, mov64r(4, 2), alu64i(OpADD, 4, 8), jmpr(OpJGT, 4, 3, 1), ldx(SizeDW, 0, 2, 0), exit()),
		prog(mov64r(6, 1), ldabs(SizeW, 2), ldind(SizeH, 6, 1), exit()),
		lookupHead(nil, 0, jmpi(OpJEQ, 0, 0, 3), mov64i(1, 1), xadd(SizeDW, 0, 1, 0), st(SizeW, 0, 8, 5), mov64i(0, 0), exit()),
		func() *Code {
			c := ringHead(nil, 16, mov64r(6, 0), st(SizeDW, 6, 0, 9), mov64r(1, 6), call(protoSubmit), mov64i(0, 0), exit())
			c.Insns[0].Aux.MapIdx = 3 // the ring is Maps[2]
			return c
		}(),
		prog(stx(SizeDW, RegFP, 1, -8), st(SizeB, RegFP, -8, 0), ldx(SizeDW, 1, RegFP, -8), ctxld(SizeW, 0, 1, 0, fMark, ctx.Scalar, 0), exit()),
		prog(ldimm64(1, 7), alu64i(OpMOD, 1, 0), alu32r(OpARSH, 1, 1), endian(EndToBE, 1, 32), mov64r(0, 1), exit()),
		prog(ctxld(SizeW, 2, 1, 0, fSk, ctx.SockCommon, 0), ctxld(SizeW, 0, 2, 0, fSockMark, ctx.Scalar, 0), exit()),
		prog(mov64i(2, 0x1ff), ctxst(SizeB, 1, 2, 0, fMark), mov64i(0, 0), exit()),
		prog(ja(-1)),
	} {
		out = append(out, fuzzEncode(0x15, c))
	}
	return append(out, []byte{}, []byte{0xff, 0x18, 0x01, 0, 0, 1, 2, 3, 4})
}

// The seeds are f.Add only (no testdata/fuzz corpus): they run as part of go
// test, and TestInterpRandomInputs feeds the same body mutated seeds and
// random bytes.
func FuzzInterp(f *testing.F) {
	for _, s := range fuzzSeeds() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in []byte) { fuzzOne(t, in) })
}

func TestInterpRandomInputs(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	seeds := fuzzSeeds()
	for i := 0; i < 30000; i++ {
		var in []byte
		switch i % 3 {
		case 0: // pure noise
			in = make([]byte, 1+rng.Intn(12*40))
			rng.Read(in)
		default: // a seed with a few mutated bytes (or a mutated Aux)
			in = append([]byte(nil), seeds[rng.Intn(len(seeds))]...)
			for k := rng.Intn(4); k >= 0 && len(in) > 0; k-- {
				if i%3 == 2 && len(in) > 12 {
					// Aux bytes of a random slot.
					j := 1 + rng.Intn((len(in)-1)/12)*12 + 8 + rng.Intn(4)
					if j < len(in) {
						in[j] = byte(rng.Intn(256))
					}
					continue
				}
				in[rng.Intn(len(in))] = byte(rng.Intn(256))
			}
		}
		fuzzOne(t, in)
	}
}

var fuzzCPUs = NewCPUSlots(2)

// fuzzOne runs one fuzz input without the panic net: a panic, a stray write
// or an unbounded run fails the test.
func fuzzOne(t testing.TB, in []byte) {
	if len(in) == 0 {
		return
	}
	flags, in := in[0], in[1:]
	const maxSlots = 96
	n := len(in) / 12
	if n > maxSlots {
		n = maxSlots
	}
	raw := make([]linux.EBPFInstruction, n)
	for i := range raw {
		b := in[i*12:]
		raw[i] = linux.EBPFInstruction{Code: b[0], Registers: b[1], Offset: int16(binary.LittleEndian.Uint16(b[2:])), Immediate: int32(binary.LittleEndian.Uint32(b[4:]))}
	}
	insns, err := Decode(raw)
	if err != nil {
		return
	}
	for i := range insns {
		fuzzAux(&insns[i], in[i*12+8:i*12+12])
	}

	m0 := newFakeMap(16, 0)
	m1 := newFakeMap(8, linux.BPF_F_RDONLY_PROG)
	ring := newFakeRing()
	cx := newFakeCtx(int(flags>>2) % 40)
	cx.fields[fMark] = uint64(flags) * 0x0101010101010101
	cx.fields[fSk] = uint64(flags & 1)
	code := &Code{Insns: insns, Maps: []maps.Map{m0, m1, ring}, PacketWrite: flags&1 != 0}
	var cxi ctx.Context = cx
	if flags&2 != 0 {
		cxi = loaderCtx{cx}
	}

	_, executed, err := run(code, cxi, fuzzCPUs, false)
	if err != nil && !errors.Is(err, ErrDefect) && !errors.Is(err, ErrCtxStoreRefused) {
		t.Fatalf("unexpected error %v", err)
	}
	if executed > MaxRunInsns {
		t.Fatalf("executed %d instructions, budget %d", executed, MaxRunInsns)
	}
	cx.checkGuards(t)
	m0.checkGuards(t)
	m1.checkGuards(t)
	ring.checkGuards(t)
	if ring.reserved != 0 {
		t.Fatalf("%d ring reservations left behind", ring.reserved)
	}
}
