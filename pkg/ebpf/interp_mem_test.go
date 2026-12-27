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
	"runtime"
	"sync"
	"testing"
	"unsafe"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf/ctx"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
)

// These tests feed deliberately unsafe code (no verifier ran) to the
// interpreter. Each unsafe access must end the run with a defect, never panic
// and never touch memory outside a region.

type memCase struct {
	name string
	code *Code
	want uint64 // when !bad
	bad  bool   // want a defect
}

func runMemCases(t *testing.T, cx ctx.Context, cases []memCase) {
	t.Helper()
	for _, c := range cases {
		if c.bad {
			wantDefect(t, c.name, c.code, cx)
		} else {
			wantRet(t, c.name, c.code, cx, c.want)
		}
	}
}

func TestStackBounds(t *testing.T) {
	runMemCases(t, nil, []memCase{
		{name: "dw at fp-8", code: prog(ldx(SizeDW, 0, RegFP, -8), exit())},
		{name: "dw at fp-512", code: prog(ldx(SizeDW, 0, RegFP, -512), exit())},
		{name: "b at fp-1", code: prog(ldx(SizeB, 0, RegFP, -1), exit())},
		{name: "dw at fp", bad: true, code: prog(ldx(SizeDW, 0, RegFP, 0), exit())},
		{name: "b at fp", bad: true, code: prog(ldx(SizeB, 0, RegFP, 0), exit())},
		{name: "b at fp-513", bad: true, code: prog(ldx(SizeB, 0, RegFP, -513), exit())},
		{name: "dw at fp-4", bad: true, code: prog(ldx(SizeDW, 0, RegFP, -4), exit())},
		{name: "w at fp-4", code: prog(ldx(SizeW, 0, RegFP, -4), exit())},
		{name: "store b at fp", bad: true, code: prog(st(SizeB, RegFP, 0, 1), exit())},
		{name: "store dw at fp-4", bad: true, code: prog(st(SizeDW, RegFP, -4, 1), exit())},
		{name: "store dw at fp-513", bad: true, code: prog(st(SizeDW, RegFP, -513, 1), exit())},
		{name: "pointer moved below the stack", bad: true, code: prog(stackPtr(1, -513), ldx(SizeB, 0, 1, 0), exit())},
		{name: "pointer moved to the end", bad: true, code: prog(stackPtr(1, 0), ldx(SizeB, 0, 1, 0), exit())},
		{name: "pointer moved by a huge scalar", bad: true, code: prog(mov64r(1, RegFP), ldimm64(2, 1<<63), alu64r(OpADD, 1, 2), ldx(SizeB, 0, 1, -1), exit())},
		{name: "pointer wrapped around zero", bad: true, code: prog(mov64r(1, RegFP), ldimm64(2, maxU64), alu64r(OpADD, 1, 2), alu64i(OpADD, 1, -600), ldx(SizeB, 0, 1, 0), exit())},
		{name: "pointer moved back inside", code: prog(mov64r(1, RegFP), alu64i(OpADD, 1, -8), ldx(SizeDW, 0, 1, 0), exit())},
		{name: "store then load", want: 0x1122334455667788, code: prog(
			ldimm64(1, 0x1122334455667788), stx(SizeDW, RegFP, 1, -16), ldx(SizeDW, 0, RegFP, -16), exit())},
		{name: "narrow loads zero-extend", want: 0x88, code: prog(
			ldimm64(1, 0x1122334455667788), stx(SizeDW, RegFP, 1, -16), ldx(SizeB, 0, RegFP, -16), exit())},
		{name: "h load", want: 0x7788, code: prog(
			ldimm64(1, 0x1122334455667788), stx(SizeDW, RegFP, 1, -16), ldx(SizeH, 0, RegFP, -16), exit())},
		{name: "st truncates the immediate", want: 0xff, code: prog(st(SizeDW, RegFP, -8, 0), st(SizeB, RegFP, -8, -1), ldx(SizeDW, 0, RegFP, -8), exit())},
		{name: "st dw sign-extends", want: maxU64, code: prog(st(SizeDW, RegFP, -8, -1), ldx(SizeDW, 0, RegFP, -8), exit())},
	})
}

func TestStackZeroedPerRun(t *testing.T) {
	dirty := prog(ldimm64(1, maxU64), stx(SizeDW, RegFP, 1, -8), stx(SizeDW, RegFP, 1, -512), mov64i(6, 5), mov64i(0, 1), exit())
	clean := prog(ldx(SizeDW, 0, RegFP, -8), ldx(SizeDW, 2, RegFP, -512), alu64r(OpOR, 0, 2), alu64r(OpOR, 0, 6), exit())
	for i := 0; i < 4; i++ {
		wantRet(t, "dirty", dirty, nil, 1)
		wantRet(t, "clean", clean, nil, 0)
	}
}

func TestFrameAndRegistersStartClean(t *testing.T) {
	cx := newFakeCtx(0)
	cx.fields[fMark] = 9
	// R1 is the context, R10 is the frame pointer, everything else is zero.
	wantRet(t, "r1 is ctx", prog(ctxld(SizeW, 0, 1, 0, fMark, ctx.Scalar, 0), exit()), cx, 9)
	wantRet(t, "r2..r9 are zero", prog(
		mov64r(0, 2), alu64r(OpOR, 0, 3), alu64r(OpOR, 0, 4), alu64r(OpOR, 0, 5),
		alu64r(OpOR, 0, 6), alu64r(OpOR, 0, 7), alu64r(OpOR, 0, 8), alu64r(OpOR, 0, 9), exit()), cx, 0)
	wantRet(t, "fp minus a stack pointer", prog(stackPtr(2, -24), mov64r(0, RegFP), alu64r(OpSUB, 0, 2), exit()), nil, 24)
}

func TestFramePointerIsReadOnly(t *testing.T) {
	runMemCases(t, nil, []memCase{
		{name: "mov to r10", bad: true, code: prog(mov64i(RegFP, 0), exit())},
		{name: "add to r10", bad: true, code: prog(alu64i(OpADD, RegFP, -8), exit())},
		{name: "ldx into r10", bad: true, code: prog(ldx(SizeDW, RegFP, RegFP, -8), exit())},
		{name: "ld_imm64 into r10", bad: true, code: prog(ldimm64(RegFP, 1), exit())},
	})
}

func TestContextAccess(t *testing.T) {
	cx := newFakeCtx(0)
	cx.fields[fMark] = 0x11223344
	withStImm := st(SizeW, 1, 0, 9)
	withStImm.Aux.CtxField = uint16(fMark)

	runMemCases(t, cx, []memCase{
		{name: "w", want: 0x11223344, code: prog(ctxld(SizeW, 0, 1, 0, fMark, ctx.Scalar, 0), exit())},
		{name: "narrow b at shift 1", want: 0x33, code: prog(ctxld(SizeB, 0, 1, 1, fMark, ctx.Scalar, 1), exit())},
		{name: "narrow h at shift 2", want: 0x1122, code: prog(ctxld(SizeH, 0, 1, 2, fMark, ctx.Scalar, 2), exit())},
		{name: "narrow b at shift 0", want: 0x44, code: prog(ctxld(SizeB, 0, 1, 0, fMark, ctx.Scalar, 0), exit())},
		{name: "no recorded field", bad: true, code: prog(ldx(SizeW, 0, 1, 0), exit())},
		{name: "modified ctx pointer", bad: true, code: prog(alu64i(OpADD, 1, 4), ctxld(SizeW, 0, 1, 0, fMark, ctx.Scalar, 0), exit())},
		{name: "scalar base", bad: true, code: prog(mov64i(1, 0), ctxld(SizeW, 0, 1, 0, fMark, ctx.Scalar, 0), exit())},
		{name: "result kind that is no ctx result", bad: true, code: prog(ctxld(SizeW, 0, 1, 0, fMark, ctx.Stack, 0), exit())},
		{name: "field annotation on a stack store is ignored", want: 0, code: prog(mov64i(2, 1), ctxst(SizeW, RegFP, 2, -8, fMark), exit())},
		{name: "store", want: 0, code: prog(mov64i(2, 7), ctxst(SizeW, 1, 2, 0, fMark), mov64i(0, 0), exit())},
		{name: "store immediate", want: 0, code: prog(withStImm, mov64i(0, 0), exit())},
		{name: "store without a field", bad: true, code: prog(mov64i(2, 7), stx(SizeW, 1, 2, 0), mov64i(0, 0), exit())},
		{name: "store narrow", want: 0, code: prog(mov64i(2, 0x1ff), ctxst(SizeB, 1, 2, 0, fMark), mov64i(0, 0), exit())},
	})
	if got := cx.fields[fMark]; got != 0xff {
		t.Errorf("last store left %#x, want 0xff (narrow store masks)", got)
	}

	// A refused store ends the run with its own error, which is not a defect.
	before := DefectCount()
	_, err := runProg(prog(mov64i(2, 7), ctxst(SizeW, 1, 2, 0, fRefuse), mov64i(0, 0), exit()), cx)
	if !errors.Is(err, ErrCtxStoreRefused) || errors.Is(err, ErrDefect) {
		t.Errorf("refused store: %v, want ErrCtxStoreRefused", err)
	}
	if DefectCount() != before {
		t.Errorf("a refused store was counted as a defect")
	}

	// A pointer stored into the context is a synthetic scalar.
	cx.fields[fMark] = 0
	wantRet(t, "pointer as data", prog(ctxst(SizeDW, 1, RegFP, 0, fMark), mov64i(0, 0), exit()), cx, 0)
	if v := cx.fields[fMark]; v < 1<<48 {
		t.Errorf("stored pointer became %#x, want a synthetic value with a fixed base", v)
	}
}

func TestPacketAccess(t *testing.T) {
	cx := newFakeCtx(20)
	data := ctxld(SizeW, 2, 1, 0, fData, ctx.Packet, 0)
	end := ctxld(SizeW, 3, 1, 4, fDataEnd, ctx.PacketEnd, 0)
	p := func(tail ...any) *Code {
		parts := append([]any{data, end}, tail...)
		return prog(parts...)
	}
	runMemCases(t, cx, []memCase{
		{name: "first byte", want: 1, code: p(ldx(SizeB, 0, 2, 0), exit())},
		{name: "last byte", want: 20, code: p(ldx(SizeB, 0, 2, 19), exit())},
		{name: "dw at the end", want: 0x14131211100f0e0d, code: p(ldx(SizeDW, 0, 2, 12), exit())},
		{name: "dw past the end", bad: true, code: p(ldx(SizeDW, 0, 2, 13), exit())},
		{name: "byte past the end", bad: true, code: p(ldx(SizeB, 0, 2, 20), exit())},
		{name: "byte before the start", bad: true, code: p(ldx(SizeB, 0, 2, -1), exit())},
		{name: "pointer moved past the end", bad: true, code: p(alu64i(OpADD, 2, 20), ldx(SizeB, 0, 2, 0), exit())},
		{name: "pointer moved back", want: 1, code: p(alu64i(OpADD, 2, 20), alu64i(OpSUB, 2, 20), ldx(SizeB, 0, 2, 0), exit())},
		{name: "data_end is no pointer to read", bad: true, code: p(ldx(SizeB, 0, 3, 0), exit())},
		{name: "data_end minus one", bad: true, code: p(alu64i(OpSUB, 3, 1), ldx(SizeB, 0, 3, 0), exit())},
		{name: "packet write without PacketWrite", bad: true, code: p(st(SizeB, 2, 0, 7), mov64i(0, 0), exit())},
		{name: "scalar base", bad: true, code: p(mov64i(2, 5), ldx(SizeB, 0, 2, 0), exit())},
		{name: "meta pointer is no data", bad: true, code: prog(ctxld(SizeW, 2, 1, 0, fData, ctx.PacketMeta, 0), ldx(SizeB, 0, 2, 0), exit())},
		{name: "bounds check passes", want: 20, code: p(
			mov64r(4, 2), alu64i(OpADD, 4, 20), jmpr(OpJGT, 4, 3, 2), ldx(SizeB, 0, 2, 19), exit(), mov64i(0, 0xff), exit())},
		{name: "bounds check fails", want: 0xff, code: p(
			mov64r(4, 2), alu64i(OpADD, 4, 21), jmpr(OpJGT, 4, 3, 2), ldx(SizeB, 0, 2, 19), exit(), mov64i(0, 0xff), exit())},
		{name: "lt form", want: 0xff, code: p(
			mov64r(4, 2), alu64i(OpADD, 4, 21), jmpr(OpJLT, 3, 4, 2), ldx(SizeB, 0, 2, 19), exit(), mov64i(0, 0xff), exit())},
		{name: "end minus data is the length", want: 20, code: p(mov64r(0, 3), alu64r(OpSUB, 0, 2), exit())},
	})
	cx.checkGuards(t)

	empty := newFakeCtx(0)
	wantDefect(t, "empty packet", p(ldx(SizeB, 0, 2, 0), exit()), empty)

	// Writes need PacketWrite.
	c := p(st(SizeB, 2, 0, 7), st(SizeW, 2, 16, 0x01020304), mov64i(0, 0), exit())
	c.PacketWrite = true
	wantRet(t, "packet write", c, cx, 0)
	if cx.pkt[0] != 7 || cx.pkt[16] != 4 || cx.pkt[19] != 1 {
		t.Errorf("packet after write: % x", cx.pkt)
	}
	c = p(st(SizeW, 2, 17, 0), mov64i(0, 0), exit())
	c.PacketWrite = true
	wantDefect(t, "packet write past the end", c, cx)
	cx.checkGuards(t)
}

func lookupHead(m maps.Map, key int32, tail ...any) *Code {
	parts := []any{st(SizeW, RegFP, -4, key), ldmap(1, 0), stackPtr(2, -4), call(protoLookup)}
	c := prog(append(parts, tail...)...)
	c.Maps = []maps.Map{m}
	return c
}

func TestMapValueAccess(t *testing.T) {
	m := newFakeMap(16, 0)
	m.value()[8] = 9
	runMemCases(t, nil, []memCase{
		{name: "dw at 8", want: 9, code: lookupHead(m, 0, ldx(SizeDW, 0, 0, 8), exit())},
		{name: "dw at 0", want: 0, code: lookupHead(m, 0, ldx(SizeDW, 0, 0, 0), exit())},
		{name: "dw at 9", bad: true, code: lookupHead(m, 0, ldx(SizeDW, 0, 0, 9), exit())},
		{name: "b at 16", bad: true, code: lookupHead(m, 0, ldx(SizeB, 0, 0, 16), exit())},
		{name: "b at -1", bad: true, code: lookupHead(m, 0, ldx(SizeB, 0, 0, -1), exit())},
		{name: "store b at 16", bad: true, code: lookupHead(m, 0, st(SizeB, 0, 16, 1), mov64i(0, 0), exit())},
		{name: "store dw at 12", bad: true, code: lookupHead(m, 0, st(SizeDW, 0, 12, 1), mov64i(0, 0), exit())},
		{name: "pointer moved past", bad: true, code: lookupHead(m, 0, alu64i(OpADD, 0, 16), ldx(SizeB, 0, 0, 0), exit())},
		{name: "deref of the scalar zero after a miss", bad: true, code: lookupHead(m, 1, ldx(SizeB, 0, 0, 0), exit())},
		{name: "miss is scalar zero", want: 0, code: lookupHead(m, 1, jmpi(OpJEQ, 0, 0, 1), ldx(SizeB, 0, 0, 0), exit())},
		{name: "a hit is no scalar zero", want: 7, code: lookupHead(m, 0, jmpi(OpJEQ, 0, 0, 2), mov64i(0, 7), exit(), mov64i(0, 9), exit())},
		{name: "write and read back", want: 42, code: lookupHead(m, 0, st(SizeDW, 0, 8, 42), ldx(SizeDW, 0, 0, 8), exit())},
		{name: "pointer difference", want: 8, code: lookupHead(m, 0, mov64r(6, 0), alu64i(OpADD, 6, 8), alu64r(OpSUB, 6, 0), mov64r(0, 6), exit())},
		{name: "r1 is scalar after the call", bad: true, code: lookupHead(m, 0, ldx(SizeB, 0, 1, 0), exit())},
		{name: "spilled value pointer", want: 42, code: lookupHead(m, 0, stx(SizeDW, RegFP, 0, -16), ldx(SizeDW, 6, RegFP, -16), ldx(SizeB, 0, 6, 8), exit())},
		{name: "map pointer is no memory", bad: true, code: func() *Code {
			c := prog(ldmap(1, 0), ldx(SizeB, 0, 1, 0), exit())
			c.Maps = []maps.Map{m}
			return c
		}()},
		{name: "map pointer is no store target", bad: true, code: func() *Code {
			c := prog(ldmap(1, 0), st(SizeB, 1, 0, 0), mov64i(0, 0), exit())
			c.Maps = []maps.Map{m}
			return c
		}()},
	})
	if v := binary.NativeEndian.Uint64(m.value()[8:]); v != 42 {
		t.Errorf("value after the store: %d", v)
	}
	m.checkGuards(t)
}

func TestMapValueFlags(t *testing.T) {
	ro := newFakeMap(16, linux.BPF_F_RDONLY_PROG)
	wo := newFakeMap(16, linux.BPF_F_WRONLY_PROG)
	rw := newFakeMap(16, 0)
	runMemCases(t, nil, []memCase{
		{name: "read rdonly", want: 0, code: lookupHead(ro, 0, ldx(SizeDW, 0, 0, 0), exit())},
		{name: "write rdonly", bad: true, code: lookupHead(ro, 0, st(SizeDW, 0, 0, 1), mov64i(0, 0), exit())},
		{name: "atomic on rdonly", bad: true, code: lookupHead(ro, 0, mov64i(1, 1), xadd(SizeDW, 0, 1, 0), mov64i(0, 0), exit())},
		{name: "write wronly", want: 0, code: lookupHead(wo, 0, st(SizeDW, 0, 0, 1), mov64i(0, 0), exit())},
		{name: "read wronly", bad: true, code: lookupHead(wo, 0, ldx(SizeDW, 0, 0, 0), exit())},
		{name: "atomic on wronly", bad: true, code: lookupHead(wo, 0, mov64i(1, 1), xadd(SizeDW, 0, 1, 0), mov64i(0, 0), exit())},
		{name: "rw", want: 3, code: lookupHead(rw, 0, st(SizeDW, 0, 0, 3), ldx(SizeDW, 0, 0, 0), exit())},
	})
	if got := binary.NativeEndian.Uint64(ro.value()); got != 0 {
		t.Errorf("rdonly map changed to %d", got)
	}
	for _, m := range []*fakeMap{ro, wo, rw} {
		m.checkGuards(t)
	}
}

func TestMapValueDirectLoad(t *testing.T) {
	m := newFakeMap(16, 0)
	m.value()[8] = 9
	mkc := func(off int32, tail ...any) *Code {
		c := prog(append([]any{ldmapval(0, 0, off)}, tail...)...)
		c.Maps = []maps.Map{m}
		return c
	}
	runMemCases(t, nil, []memCase{
		{name: "value at 8", want: 9, code: mkc(8, ldx(SizeDW, 0, 0, 0), exit())},
		{name: "value at 0 plus insn offset", want: 9, code: mkc(0, ldx(SizeDW, 0, 0, 8), exit())},
		{name: "past the value", bad: true, code: mkc(9, ldx(SizeDW, 0, 0, 0), exit())},
		{name: "negative offset", bad: true, code: mkc(-8, ldx(SizeDW, 0, 0, 0), exit())},
	})
	// Not a map this load can serve.
	bad := prog(ldmapval(0, 0, 0), exit())
	bad.Maps = []maps.Map{newFakeRing()}
	wantDefect(t, "direct value of a ring", bad, nil)
	bad = prog(ldmapval(0, 3, 0), exit())
	bad.Maps = []maps.Map{m}
	wantDefect(t, "map index out of range (value)", bad, nil)
	bad = prog(ldmap(0, 3), exit())
	bad.Maps = []maps.Map{m}
	wantDefect(t, "map index out of range", bad, nil)
	wantDefect(t, "no maps", prog(ldmap(0, 0), exit()), nil)
	m.checkGuards(t)
}

func TestAtomicAdd(t *testing.T) {
	runMemCases(t, nil, []memCase{
		{name: "stack dw", want: 12, code: prog(st(SizeDW, RegFP, -8, 5), mov64i(1, 7), xadd(SizeDW, RegFP, 1, -8), ldx(SizeDW, 0, RegFP, -8), exit())},
		{name: "stack w wraps in 32 bits", want: 0xffffffff00000000, code: prog(
			st(SizeDW, RegFP, -8, -1), mov64i(1, 1), xadd(SizeW, RegFP, 1, -8), ldx(SizeDW, 0, RegFP, -8), exit())},
		{name: "stack out of bounds", bad: true, code: prog(mov64i(1, 1), xadd(SizeDW, RegFP, 1, 0), mov64i(0, 0), exit())},
		{name: "ctx", bad: true, code: prog(mov64i(2, 1), xadd(SizeW, 1, 2, 0), mov64i(0, 0), exit())},
		{name: "scalar base", bad: true, code: prog(mov64i(2, 1), mov64i(3, 8), xadd(SizeW, 3, 2, 0), mov64i(0, 0), exit())},
		{name: "byte size", bad: true, code: prog(mov64i(1, 1), xadd(SizeB, RegFP, 1, -8), mov64i(0, 0), exit())},
		{name: "half size", bad: true, code: prog(mov64i(1, 1), xadd(SizeH, RegFP, 1, -8), mov64i(0, 0), exit())},
	})
	for _, imm := range []int32{0x01, 0x40, 0x41, 0x50, 0xa0, 0xe1, 0xf1, 0x100} {
		i := xadd(SizeDW, RegFP, 1, -8)
		i.Imm = imm
		wantDefect(t, "atomic op other than add", prog(mov64i(1, 1), i, mov64i(0, 0), exit()), nil)
	}

	m := newFakeMap(16, 0)
	wantRet(t, "map dw", lookupHead(m, 0, mov64i(1, 5), xadd(SizeDW, 0, 1, 8), mov64i(0, 0), exit()), nil, 0)
	wantRet(t, "map w", lookupHead(m, 0, mov64i(1, 6), xadd(SizeW, 0, 1, 4), mov64i(0, 0), exit()), nil, 0)
	wantDefect(t, "map dw at 4 is misaligned", lookupHead(m, 0, mov64i(1, 1), xadd(SizeDW, 0, 1, 4), mov64i(0, 0), exit()), nil)
	wantDefect(t, "map w at 2 is misaligned", lookupHead(m, 0, mov64i(1, 1), xadd(SizeW, 0, 1, 2), mov64i(0, 0), exit()), nil)
	wantDefect(t, "map dw past the value", lookupHead(m, 0, mov64i(1, 1), xadd(SizeDW, 0, 1, 16), mov64i(0, 0), exit()), nil)
	if got := binary.NativeEndian.Uint64(m.value()[8:]); got != 5 {
		t.Errorf("dw add left %d, want 5", got)
	}
	if got := binary.NativeEndian.Uint32(m.value()[4:]); got != 6 {
		t.Errorf("w add left %d, want 6", got)
	}
	m.checkGuards(t)
}

func TestAtomicAddConcurrent(t *testing.T) {
	m := newFakeMap(16, 0)
	c := lookupHead(m, 0,
		jmpi(OpJEQ, 0, 0, 4),
		mov64i(1, 1), xadd(SizeDW, 0, 1, 0), xadd(SizeW, 0, 1, 8),
		mov64i(0, 0),
		exit())
	const workers, runs = 8, 2000
	cpus := NewCPUSlots(3)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < runs; i++ {
				if _, err := Run(c, nil, cpus); err != nil {
					t.Errorf("Run: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	v := m.value()
	if got := binary.NativeEndian.Uint64(v); got != workers*runs {
		t.Errorf("dw sum %d, want %d", got, workers*runs)
	}
	if got := binary.NativeEndian.Uint32(v[8:]); got != workers*runs {
		t.Errorf("w sum %d, want %d", got, workers*runs)
	}
	m.checkGuards(t)
}

func ringHead(r *fakeRing, size int32, tail ...any) *Code {
	parts := []any{ldmap(1, 0), mov64i(2, size), call(protoReserve)}
	c := prog(append(parts, tail...)...)
	c.Maps = []maps.Map{r}
	return c
}

func cat(parts ...[]any) []any {
	var out []any
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func TestRingbufRecords(t *testing.T) {
	submit := []any{mov64r(1, 6), call(protoSubmit)}

	r := newFakeRing()
	wantRet(t, "reserve, write, submit", ringHead(r, 16, cat(
		[]any{mov64r(6, 0), st(SizeDW, 6, 0, 0x77), st(SizeDW, 6, 8, 0x78), ldx(SizeDW, 7, 6, 8)},
		submit,
		[]any{mov64r(0, 7), exit()})...), nil, 0x78)
	if r.submitted != 1 || r.reserved != 0 || r.discarded != 0 {
		t.Errorf("ring after submit: submitted %d reserved %d discarded %d", r.submitted, r.reserved, r.discarded)
	}
	if r.raw[guardLen] != 0x77 {
		t.Errorf("record data not written: %#x", r.raw[guardLen])
	}
	r.checkGuards(t)

	r = newFakeRing()
	wantRet(t, "discard", ringHead(r, 8, mov64r(6, 0), mov64r(1, 6), call(protoDiscard), mov64i(0, 0), exit()), nil, 0)
	if r.discarded != 1 || r.reserved != 0 {
		t.Errorf("ring after discard: discarded %d reserved %d", r.discarded, r.reserved)
	}

	// Each unsafe use ends the run and leaves no reservation behind.
	for name, mkc := range map[string]func(*fakeRing) *Code{
		"read after submit": func(r *fakeRing) *Code {
			return ringHead(r, 16, cat([]any{mov64r(6, 0)}, submit, []any{ldx(SizeB, 0, 6, 0), exit()})...)
		},
		"write after submit": func(r *fakeRing) *Code {
			return ringHead(r, 16, cat([]any{mov64r(6, 0)}, submit, []any{st(SizeB, 6, 0, 1), mov64i(0, 0), exit()})...)
		},
		"fill after submit": func(r *fakeRing) *Code {
			return ringHead(r, 16, cat([]any{mov64r(6, 0), stx(SizeDW, RegFP, 6, -8)}, submit,
				[]any{ldx(SizeDW, 7, RegFP, -8), ldx(SizeB, 0, 7, 0), exit()})...)
		},
		"copy used after submit": func(r *fakeRing) *Code {
			return ringHead(r, 16, cat([]any{mov64r(6, 0), mov64r(8, 0)}, submit, []any{ldx(SizeB, 0, 8, 0), exit()})...)
		},
		"submit twice": func(r *fakeRing) *Code {
			return ringHead(r, 16, cat([]any{mov64r(6, 0)}, submit, []any{mov64r(1, 6), call(protoSubmit), mov64i(0, 0), exit()})...)
		},
		"read past the record": func(r *fakeRing) *Code {
			return ringHead(r, 16, ldx(SizeDW, 7, 0, 16), mov64i(0, 0), exit())
		},
		"read straddling the record": func(r *fakeRing) *Code {
			return ringHead(r, 16, ldx(SizeDW, 7, 0, 12), mov64i(0, 0), exit())
		},
		"read before the record": func(r *fakeRing) *Code {
			return ringHead(r, 16, ldx(SizeB, 7, 0, -1), mov64i(0, 0), exit())
		},
		"write past the record": func(r *fakeRing) *Code {
			return ringHead(r, 16, st(SizeB, 0, 16, 1), mov64i(0, 0), exit())
		},
		"never released": func(r *fakeRing) *Code {
			return ringHead(r, 16, mov64i(0, 0), exit())
		},
		"record returned": func(r *fakeRing) *Code {
			return ringHead(r, 16, exit())
		},
		"atomic on a record": func(r *fakeRing) *Code {
			return ringHead(r, 16, mov64i(1, 1), xadd(SizeDW, 0, 1, 0), mov64i(0, 0), exit())
		},
		"submit something else": func(r *fakeRing) *Code {
			return ringHead(r, 16, stackPtr(1, -8), call(protoSubmit), mov64i(0, 0), exit())
		},
		"submit a scalar": func(r *fakeRing) *Code {
			return ringHead(r, 16, mov64i(1, 0), call(protoSubmit), mov64i(0, 0), exit())
		},
		"NULL record": func(r *fakeRing) *Code {
			return ringHead(r, 0, ldx(SizeB, 0, 0, 0), exit())
		},
	} {
		rr := newFakeRing()
		wantDefect(t, name, mkc(rr), nil)
		if rr.reserved != 0 {
			t.Errorf("%s: %d reservations left behind", name, rr.reserved)
		}
		rr.checkGuards(t)
	}

	r = newFakeRing()
	wantRet(t, "NULL reserve is scalar zero", ringHead(r, 0, jmpi(OpJEQ, 0, 0, 1), ldx(SizeB, 0, 0, 0), mov64i(0, 3), exit()), nil, 3)
}

func TestSpillFill(t *testing.T) {
	cx := newFakeCtx(0)
	cx.fields[fMark] = 21
	useR1 := ctxld(SizeW, 0, 1, 0, fMark, ctx.Scalar, 0)
	runMemCases(t, cx, []memCase{
		{name: "round trip", want: 21, code: prog(stx(SizeDW, RegFP, 1, -8), mov64i(1, 0), ldx(SizeDW, 1, RegFP, -8), useR1, exit())},
		{name: "round trip at the lowest slot", want: 21, code: prog(stx(SizeDW, RegFP, 1, -512), mov64i(1, 0), ldx(SizeDW, 1, RegFP, -512), useR1, exit())},
		{name: "partial overwrite by a byte", bad: true, code: prog(stx(SizeDW, RegFP, 1, -8), st(SizeB, RegFP, -8, 0), ldx(SizeDW, 1, RegFP, -8), useR1, exit())},
		{name: "partial overwrite by a byte at the end", bad: true, code: prog(stx(SizeDW, RegFP, 1, -8), st(SizeB, RegFP, -1, 0), ldx(SizeDW, 1, RegFP, -8), useR1, exit())},
		{name: "partial overwrite by a word", bad: true, code: prog(stx(SizeDW, RegFP, 1, -8), st(SizeW, RegFP, -4, 0), ldx(SizeDW, 1, RegFP, -8), useR1, exit())},
		{name: "overwrite by a straddling dw", bad: true, code: prog(stx(SizeDW, RegFP, 1, -8), st(SizeDW, RegFP, -12, 0), ldx(SizeDW, 1, RegFP, -8), useR1, exit())},
		{name: "full overwrite by a scalar", bad: true, code: prog(stx(SizeDW, RegFP, 1, -8), st(SizeDW, RegFP, -8, 0), ldx(SizeDW, 1, RegFP, -8), useR1, exit())},
		{name: "overwrite by a helper", bad: true, code: prog(
			stx(SizeDW, RegFP, 1, -8), stackPtr(1, -8), mov64i(2, 1), call(protoWrite),
			ldx(SizeDW, 1, RegFP, -8), useR1, exit())},
		{name: "overwrite by an atomic add", bad: true, code: prog(
			stx(SizeDW, RegFP, 1, -8), mov64i(2, 1), xadd(SizeDW, RegFP, 2, -8), ldx(SizeDW, 1, RegFP, -8), useR1, exit())},
		{name: "narrow fill is a scalar", bad: true, code: prog(stx(SizeDW, RegFP, 1, -8), ldx(SizeW, 1, RegFP, -8), useR1, exit())},
		{name: "unaligned spill is data", bad: true, code: prog(stx(SizeDW, RegFP, 1, -12), ldx(SizeDW, 1, RegFP, -12), useR1, exit())},
		{name: "w store of a pointer is data", bad: true, code: prog(stx(SizeW, RegFP, 1, -8), ldx(SizeDW, 1, RegFP, -8), useR1, exit())},
		{name: "fill from the wrong slot", bad: true, code: prog(stx(SizeDW, RegFP, 1, -8), ldx(SizeDW, 1, RegFP, -16), useR1, exit())},
		{name: "spill a stack pointer", want: 5, code: prog(
			stackPtr(2, -16), stx(SizeDW, RegFP, 2, -8), ldx(SizeDW, 3, RegFP, -8), st(SizeB, 3, 0, 5), ldx(SizeB, 0, RegFP, -16), exit())},
		{name: "spilled stack pointer keeps its bounds", bad: true, code: prog(
			stackPtr(2, -16), stx(SizeDW, RegFP, 2, -8), ldx(SizeDW, 3, RegFP, -8), alu64i(OpADD, 3, 520), st(SizeB, 3, 0, 5), mov64i(0, 0), exit())},
		{name: "spilled scalar stays scalar", bad: true, code: prog(
			mov64i(2, 8), stx(SizeDW, RegFP, 2, -8), ldx(SizeDW, 1, RegFP, -8), useR1, exit())},
		{name: "respill after a clear", want: 21, code: prog(
			stx(SizeDW, RegFP, 1, -8), st(SizeB, RegFP, -8, 0), stx(SizeDW, RegFP, 1, -8), ldx(SizeDW, 1, RegFP, -8), useR1, exit())},
		{name: "spill leaves neighbours alone", want: 21, code: prog(
			stx(SizeDW, RegFP, 1, -8), stx(SizeDW, RegFP, 1, -16), st(SizeDW, RegFP, -16, 0), ldx(SizeDW, 1, RegFP, -8), useR1, exit())},
	})

	// A pooled run state must not carry a spill into the next run.
	wantRet(t, "run 1", prog(stx(SizeDW, RegFP, 1, -8), mov64i(0, 0), exit()), cx, 0)
	wantDefect(t, "run 2 fills nothing", prog(ldx(SizeDW, 1, RegFP, -8), useR1, exit()), cx)
	wantRet(t, "run 3 sees zeros", prog(ldx(SizeDW, 0, RegFP, -8), exit()), cx, 0)
}

func TestPointerArithmetic(t *testing.T) {
	cx := newFakeCtx(0)
	cx.fields[fMark] = 21
	useR1 := ctxld(SizeW, 0, 1, 0, fMark, ctx.Scalar, 0)
	runMemCases(t, cx, []memCase{
		{name: "ptr minus ptr", want: 8, code: prog(stackPtr(2, -8), mov64r(3, RegFP), alu64r(OpSUB, 3, 2), mov64r(0, 3), exit())},
		{name: "ptr minus ptr is scalar", bad: true, code: prog(stackPtr(2, -8), mov64r(3, RegFP), alu64r(OpSUB, 3, 2), ldx(SizeB, 0, 3, 0), exit())},
		{name: "ptr plus ptr is scalar", bad: true, code: prog(mov64r(2, RegFP), alu64r(OpADD, 2, RegFP), ldx(SizeB, 0, 2, 0), exit())},
		{name: "scalar plus ptr keeps the ptr", want: 0, code: prog(mov64i(2, -8), alu64r(OpADD, 2, RegFP), ldx(SizeDW, 0, 2, 0), exit())},
		{name: "scalar minus ptr is no ptr", bad: true, code: prog(mov64i(2, 0), alu64r(OpSUB, 2, RegFP), alu64i(OpADD, 2, 0), ldx(SizeB, 0, 2, -8), exit())},
		{name: "alu32 add on a ptr", bad: true, code: prog(mov64r(2, RegFP), alu32i(OpADD, 2, -8), ldx(SizeB, 0, 2, 0), exit())},
		{name: "alu32 mov of a ptr", bad: true, code: prog(mov32r(2, RegFP), ldx(SizeB, 0, 2, -8), exit())},
		{name: "and on a ptr", bad: true, code: prog(mov64r(2, RegFP), alu64i(OpAND, 2, -1), ldx(SizeB, 0, 2, -8), exit())},
		{name: "or on a ptr", bad: true, code: prog(mov64r(2, RegFP), alu64i(OpOR, 2, 0), ldx(SizeB, 0, 2, -8), exit())},
		{name: "mul on a ptr", bad: true, code: prog(mov64r(2, RegFP), alu64i(OpMUL, 2, 1), ldx(SizeB, 0, 2, -8), exit())},
		{name: "neg of a ptr", bad: true, code: prog(mov64r(2, RegFP), neg64(2), ldx(SizeB, 0, 2, -8), exit())},
		{name: "end of a ptr", bad: true, code: prog(mov64r(2, RegFP), endian(EndToLE, 2, 64), ldx(SizeB, 0, 2, -8), exit())},
		{name: "shift of a ptr", bad: true, code: prog(mov64r(2, RegFP), alu64i(OpLSH, 2, 0), ldx(SizeB, 0, 2, -8), exit())},
		{name: "mov of a ptr keeps it", want: 21, code: prog(mov64r(6, 1), mov64r(1, 6), useR1, exit())},
		{name: "ptr plus a constant", want: 0, code: prog(mov64r(2, RegFP), alu64i(OpADD, 2, -8), ldx(SizeDW, 0, 2, 0), exit())},
		{name: "same-region pointers compare by offset", want: 1, code: prog(
			stackPtr(2, -8), mov64i(0, 0), jmpr(OpJGT, RegFP, 2, 1), exit(), mov64i(0, 1), exit())},
		{name: "same-region pointers compare signed too", want: 1, code: prog(
			stackPtr(2, -8), mov64i(0, 0), jmpr(OpJSGT, RegFP, 2, 1), exit(), mov64i(0, 1), exit())},
		{name: "equal pointers", want: 1, code: prog(
			mov64r(2, RegFP), mov64i(0, 0), jmpr(OpJEQ, RegFP, 2, 1), exit(), mov64i(0, 1), exit())},
		{name: "pointer compared with a null", want: 1, code: prog(
			mov64i(0, 0), jmpi(OpJNE, RegFP, 0, 1), exit(), mov64i(0, 1), exit())},
		{name: "pointers of different regions differ", want: 1, code: prog(
			mov64i(0, 0), jmpr(OpJNE, RegFP, 1, 1), exit(), mov64i(0, 1), exit())},
		{name: "jmp32 on pointers", want: 0, code: prog(
			mov64i(0, 0), jmp32r(OpJEQ, RegFP, 1, 1), exit(), mov64i(0, 0), exit())},
		{name: "pointer minus itself is a scalar", want: 0, code: prog(mov64r(0, RegFP), alu64r(OpSUB, 0, RegFP), exit())},
	})

	// A pointer in R0 at exit is returned as the synthetic value of a pointer
	// used as data (Linux returns the kernel address; the verifier accepts it
	// for a privileged program).
	for name, c := range map[string]*Code{
		"pointer returned":          prog(mov64r(0, RegFP), exit()),
		"ctx pointer returned":      prog(mov64r(0, 1), exit()),
		"computed pointer returned": prog(stackPtr(0, -8), exit()),
	} {
		if got, err := runProg(c, cx); err != nil || got < 1<<48 {
			t.Errorf("%s: %#x, %v, want the synthetic value of a pointer", name, got, err)
		}
	}

	// A pointer used as data is the same synthetic value every run, with a
	// base per region, and no relation to a Go address.
	first, err := runProg(prog(mov64r(0, RegFP), alu64i(OpOR, 0, 0), exit()), cx)
	second, err2 := runProg(prog(mov64r(0, RegFP), alu64i(OpOR, 0, 0), exit()), cx)
	if err != nil || err2 != nil || first != second || first < 1<<48 {
		t.Errorf("synthetic pointer value: %#x %#x (%v, %v)", first, second, err, err2)
	}
	other, _ := runProg(prog(mov64r(0, 1), alu64i(OpOR, 0, 0), exit()), cx)
	if other == first {
		t.Errorf("stack and ctx pointers share the synthetic value %#x", other)
	}
}

// A pointer used as data is the same value whatever the Go addresses of the
// stack, the context and the map value are: nothing of the Sentry's address
// space leaks into a result or a store.
func TestSyntheticPointersIgnoreBackingAddresses(t *testing.T) {
	// The earlier rounds' objects stay alive, so every round has its own
	// addresses. (The stack is the run state's own array, outside the test's
	// control; its address does not matter here, the others differ.)
	var keep [][]byte
	var keepCtx []*fakeCtx
	var keepMap []*fakeMap
	var want [4]uint64
	for round := 0; round < 8; round++ {
		for i := 0; i < 50*(round+1); i++ {
			keep = append(keep, make([]byte, 24+round*40+i))
		}
		cx := newFakeCtx(16)
		m := newFakeMap(16, 0)
		for i := range keepCtx {
			if &keepCtx[i].raw[0] == &cx.raw[0] || &keepMap[i].words[0] == &m.words[0] {
				t.Fatalf("round %d reuses the addresses of round %d", round, i)
			}
		}
		keepCtx, keepMap = append(keepCtx, cx), append(keepMap, m)
		progs := [4]*Code{
			prog(mov64r(0, RegFP), exit()),
			prog(mov64r(0, 1), alu64i(OpADD, 0, 4), exit()),
			lookupHead(m, 0, alu64i(OpADD, 0, 8), exit()),
			prog(ctxst(SizeDW, 1, RegFP, 0, fMark), mov64i(0, 0), exit()),
		}
		for i, c := range progs {
			cx.fields[fMark] = 0
			got, err := runProg(c, cx)
			if err != nil {
				t.Fatalf("round %d prog %d: %v", round, i, err)
			}
			if i == 3 {
				got = cx.fields[fMark]
			}
			if round == 0 {
				want[i] = got
			}
			if got != want[i] || got < 1<<48 {
				t.Errorf("round %d prog %d: %#x, want the fixed synthetic value %#x", round, i, got, want[i])
			}
			for _, addr := range []uintptr{uintptr(unsafe.Pointer(&cx.raw[0])), uintptr(unsafe.Pointer(&m.words[0]))} {
				if got == uint64(addr) {
					t.Errorf("round %d prog %d: result is a real address", round, i)
				}
			}
		}
	}
	runtime.KeepAlive(keep)
}

func TestDefectsOfTheRunItself(t *testing.T) {
	unseen := prog(mov64i(0, 1), exit())
	unseen.Insns[0].Aux.Seen = false
	unseenExit := prog(mov64i(0, 1), exit())
	unseenExit.Insns[1].Aux.Seen = false
	padJump := prog(ja(1), ldimm64(0, 5), exit())
	padJump.Insns[2].Aux.Seen = true // the pad slot itself must not run

	bigLoop := func(n int32) *Code {
		return prog(mov64i(0, 0), alu64i(OpADD, 0, 1), jmpi(OpJLT, 0, n, -2), exit())
	}
	pseudoCall := call(protoCPU)
	pseudoCall.Src = PseudoCall
	btf := ldimm64(0, 1)
	btf[0].Src = PseudoBTFID
	fn := ldimm64(0, 1)
	fn[0].Src = PseudoFunc

	runMemCases(t, nil, []memCase{
		{name: "unseen first insn", bad: true, code: unseen},
		{name: "unseen exit", bad: true, code: unseenExit},
		{name: "jump into the pad slot", bad: true, code: padJump},
		{name: "no insns", bad: true, code: prog()},
		{name: "fall off the end", bad: true, code: prog(mov64i(0, 1))},
		{name: "jump past the end", bad: true, code: prog(ja(5), exit())},
		{name: "jump before the start", bad: true, code: prog(ja(-3), exit())},
		{name: "conditional jump out", bad: true, code: prog(jmpi(OpJEQ, 0, 0, 100), exit())},
		{name: "infinite loop", bad: true, code: prog(ja(-1))},
		{name: "infinite loop of two", bad: true, code: prog(mov64i(0, 0), ja(-2), exit())},
		{name: "loop at the budget", want: 499999, code: bigLoop(499999)},
		{name: "loop past the budget", bad: true, code: bigLoop(500000)},
		{name: "helper missing", bad: true, code: prog(call(nil), exit())},
		{name: "helper without a body", bad: true, code: prog(call(protoNoBody), exit())},
		{name: "helper failing its checks", bad: true, code: prog(call(protoFail), exit())},
		{name: "helper returning a bad region", bad: true, code: prog(call(protoBadRet), exit())},
		{name: "pseudo call", bad: true, code: prog(mk(ClassJMP|OpCALL, 0, PseudoCall, 0, 1), exit())},
		{name: "kfunc call", bad: true, code: prog(mk(ClassJMP|OpCALL, 0, PseudoKfuncCall, 0, 1), exit())},
		{name: "call with a helper and a pseudo src", bad: true, code: prog(pseudoCall, exit())},
		{name: "JMP32 call", bad: true, code: prog(mk(ClassJMP32|OpCALL, 0, 0, 0, 0), exit())},
		{name: "JMP32 exit", bad: true, code: prog(mk(ClassJMP32|OpEXIT, 0, 0, 0, 0))},
		{name: "JMP32 ja (gotol)", bad: true, code: prog(mk(ClassJMP32|OpJA, 0, 0, 0, 1), mov64i(0, 0), exit())},
		{name: "jcond", bad: true, code: prog(mk(ClassJMP|0xe0, 0, 0, 1, 0), mov64i(0, 0), exit())},
		{name: "alu64 end", bad: true, code: prog(mk(ClassALU64|OpEND, 0, 0, 0, 64), exit())},
		{name: "end with a bad width", bad: true, code: prog(endian(EndToBE, 0, 24), exit())},
		{name: "unknown alu op", bad: true, code: prog(mk(ClassALU64|0xe0, 0, 0, 0, 0), exit())},
		{name: "memsx load", bad: true, code: prog(mk(ClassLDX|ModeMEMSX|SizeB, 0, RegFP, -8, 0), exit())},
		{name: "ld_imm64 btf id", bad: true, code: prog(btf, exit())},
		{name: "ld_imm64 func", bad: true, code: prog(fn, exit())},
		{name: "ld dw abs", bad: true, code: prog(mov64r(6, 1), mk(ClassLD|ModeABS|SizeDW, 0, 0, 0, 0), exit())},
		{name: "st with the atomic mode", bad: true, code: prog(mk(ClassST|ModeATOMIC|SizeDW, RegFP, 0, -8, 0), exit())},
		{name: "ld with the mem mode", bad: true, code: prog(mk(ClassLD|ModeMEM|SizeDW, 0, 0, 0, 0), exit())},
		{name: "plain exit works", want: 0, code: prog(exit())},
	})

	// Defects are counted and warned about once per program.
	c := prog(ja(-1))
	before := DefectCount()
	for i := 0; i < 3; i++ {
		if _, err := runProg(c, nil); !errors.Is(err, ErrDefect) {
			t.Fatalf("run %d: %v", i, err)
		}
	}
	if got := DefectCount() - before; got != 3 {
		t.Errorf("DefectCount grew by %d, want 3", got)
	}
	if !c.defectLogged.Load() {
		t.Error("no warning was recorded for the program")
	}
	var d *Defect
	if _, err := runProg(c, nil); !errors.As(err, &d) {
		t.Errorf("error %v is no *Defect", err)
	}
}

func TestRegistersDoNotLeakBetweenRuns(t *testing.T) {
	wantRet(t, "set", prog(mov64i(6, 5), mov64r(7, RegFP), mov64i(0, 0), exit()), nil, 0)
	wantRet(t, "r6 clean", prog(mov64r(0, 6), exit()), nil, 0)
	wantDefect(t, "r7 is no ptr any more", prog(ldx(SizeB, 0, 7, -8), exit()), nil)
}

func TestLdAbsInd(t *testing.T) {
	cx := newFakeCtx(20) // bytes 1..20
	keep := mov64r(6, 1)
	runMemCases(t, cx, []memCase{
		{name: "abs b", want: 3, code: prog(keep, ldabs(SizeB, 2), exit())},
		{name: "abs h is big endian", want: 0x0304, code: prog(keep, ldabs(SizeH, 2), exit())},
		{name: "abs w is big endian", want: 0x03040506, code: prog(keep, ldabs(SizeW, 2), exit())},
		{name: "abs last byte", want: 20, code: prog(keep, ldabs(SizeB, 19), exit())},
		{name: "abs w at the end", want: 0x11121314, code: prog(keep, ldabs(SizeW, 16), exit())},
		{name: "abs w past the end ends the run with 0", want: 0, code: prog(keep, mov64i(0, 9), ldabs(SizeW, 17), mov64i(0, 9), exit())},
		{name: "abs b past the end", want: 0, code: prog(keep, ldabs(SizeB, 20), mov64i(0, 9), exit())},
		{name: "abs negative without a loader", want: 0, code: prog(keep, ldabs(SizeB, -1), mov64i(0, 9), exit())},
		{name: "abs huge", want: 0, code: prog(keep, ldabs(SizeB, 0x7fffffff), mov64i(0, 9), exit())},
		{name: "ind", want: 0x0405, code: prog(keep, mov64i(7, 3), ldind(SizeH, 7, 0), exit())},
		{name: "ind with imm", want: 0x0405, code: prog(keep, mov64i(7, 2), ldind(SizeH, 7, 1), exit())},
		{name: "ind past the end", want: 0, code: prog(keep, mov64i(7, 19), ldind(SizeH, 7, 0), mov64i(0, 9), exit())},
		{name: "ind negative sum", want: 0, code: prog(keep, mov64i(7, -5), ldind(SizeB, 7, 0), mov64i(0, 9), exit())},
		// The sum is a 64-bit value passed as the helper's int offset.
		{name: "ind offset is truncated to 32 bits", want: 1, code: prog(keep, ldimm64(7, 0x100000000), ldind(SizeB, 7, 0), exit())},
		{name: "r1-r5 are clobbered", bad: true, code: prog(keep, ldabs(SizeB, 0), ldx(SizeB, 0, 1, 0), exit())},
		{name: "r6 is not ctx", bad: true, code: prog(mov64i(6, 0), ldabs(SizeB, 0), exit())},
		{name: "r6 is a stack pointer", bad: true, code: prog(mov64r(6, RegFP), ldabs(SizeB, 0), exit())},
		{name: "r6 is kept", want: 2, code: prog(keep, ldabs(SizeB, 1), mov64r(7, 6), ctxld(SizeB, 0, 7, 0, fData, ctx.Scalar, 0), alu64i(OpADD, 0, 2), exit())},
	})

	// A context that loads through the hook sees header-relative offsets.
	lc := loaderCtx{newFakeCtx(20)}
	wantRet(t, "loader abs", prog(keep, ldabs(SizeB, 2), exit()), lc, 3)
	wantRet(t, "loader network offset", prog(keep, ldabs(SizeB, skfNetOff+2), exit()), lc, 7)
	wantRet(t, "loader out of range", prog(keep, ldabs(SizeB, skfNetOff-1), mov64i(0, 9), exit()), lc, 0)
	wantRet(t, "loader ind", prog(keep, mov64i(7, skfNetOff), ldind(SizeH, 7, 4), exit()), lc, 0x090a)
}

func TestHelperEnv(t *testing.T) {
	cx := newFakeCtx(16)
	cx.fields[fMark] = 1
	data := ctxld(SizeW, 6, 1, 0, fData, ctx.Packet, 0)
	runMemCases(t, cx, []memCase{
		{name: "write to the stack", want: 0xaaaaaaaaaaaaaaaa, code: prog(
			stackPtr(1, -8), mov64i(2, 8), call(protoWrite), ldx(SizeDW, 0, RegFP, -8), exit())},
		{name: "write 1 byte", want: 0xaa, code: prog(
			stackPtr(1, -8), mov64i(2, 1), call(protoWrite), ldx(SizeDW, 0, RegFP, -8), exit())},
		{name: "write past the stack", bad: true, code: prog(stackPtr(1, -8), mov64i(2, 9), call(protoWrite), exit())},
		{name: "write below the stack", bad: true, code: prog(stackPtr(1, -520), mov64i(2, 8), call(protoWrite), exit())},
		{name: "write the whole stack", want: 0, code: prog(stackPtr(1, -512), mov64i(2, 512), call(protoWrite), mov64i(0, 0), exit())},
		{name: "write 513 bytes", bad: true, code: prog(stackPtr(1, -512), mov64i(2, 513), call(protoWrite), exit())},
		{name: "write zero bytes", want: 0, code: prog(stackPtr(1, -8), mov64i(2, 0), call(protoWrite), mov64i(0, 0), exit())},
		{name: "write through a scalar", bad: true, code: prog(mov64i(1, 100), mov64i(2, 1), call(protoWrite), exit())},
		{name: "write through ctx", bad: true, code: prog(mov64i(2, 1), call(protoWrite), exit())},
		{name: "write to a packet without PacketWrite", bad: true, code: prog(data, mov64r(1, 6), mov64i(2, 1), call(protoWrite), exit())},
		{name: "read the stack", want: 0, code: prog(stackPtr(1, -8), mov64i(2, 8), call(protoRead), exit())},
		{name: "read past the stack", bad: true, code: prog(stackPtr(1, -8), mov64i(2, 9), call(protoRead), exit())},
		{name: "read ctx", bad: true, code: prog(mov64i(2, 4), call(protoRead), exit())},
		{name: "read the packet", want: 1 + 2 + 3 + 4, code: prog(data, mov64r(1, 6), mov64i(2, 4), call(protoRead), exit())},
		{name: "read past the packet", bad: true, code: prog(data, mov64r(1, 6), mov64i(2, 17), call(protoRead), exit())},
		{name: "read at the end of the packet", want: 16, code: prog(data, mov64r(1, 6), alu64i(OpADD, 1, 15), mov64i(2, 1), call(protoRead), exit())},
		{name: "map argument that is no map", bad: true, code: prog(mov64i(1, 0), stackPtr(2, -4), call(protoLookup), exit())},
		{name: "map argument that is a stack pointer", bad: true, code: prog(stackPtr(1, -4), stackPtr(2, -4), call(protoLookup), exit())},
		{name: "r1-r5 become scalar zero", want: 0, code: prog(
			mov64i(1, 7), mov64i(2, 7), mov64i(3, 7), mov64i(4, 7), mov64i(5, 7), call(protoCPU),
			mov64r(0, 1), alu64r(OpOR, 0, 2), alu64r(OpOR, 0, 3), alu64r(OpOR, 0, 4), alu64r(OpOR, 0, 5), exit())},
		{name: "r6-r9 survive", want: 8, code: prog(mov64i(6, 1), mov64i(7, 2), mov64i(8, 3), mov64i(9, 2), call(protoCPU),
			alu64r(OpADD, 6, 7), alu64r(OpADD, 6, 8), alu64r(OpADD, 6, 9), mov64r(0, 6), exit())},
		{name: "helper sees scalars as scalars", want: 77, code: prog(mov64i(1, 77), call(protoEcho), exit())},
		{name: "helper sees a stack pointer as its offset", want: 504, code: prog(stackPtr(1, -8), call(protoEcho), exit())},
	})

	c := prog(mov64r(7, 1), ctxld(SizeW, 6, 7, 0, fData, ctx.Packet, 0),
		mov64r(1, 6), mov64i(2, 4), call(protoWrite), ldx(SizeB, 0, 6, 0), exit())
	c.PacketWrite = true
	wantRet(t, "write to a packet", c, cx, 0xaa)
	cx.checkGuards(t)
}
