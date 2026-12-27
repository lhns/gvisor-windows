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
	"testing"

	"gvisor.dev/gvisor/pkg/ebpf/ctx"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
)

func TestALUWithOffsetIsCPUv4(t *testing.T) {
	runMemCases(t, nil, []memCase{
		{name: "movsx", bad: true, code: prog(mk(ClassALU64|OpMOV|SrcX, 0, 1, 8, 0), exit())},
		{name: "mov32sx", bad: true, code: prog(mk(ClassALU|OpMOV|SrcX, 0, 1, 16, 0), exit())},
		{name: "sdiv", bad: true, code: prog(mk(ClassALU64|OpDIV|SrcX, 0, 1, 1, 0), exit())},
		{name: "smod32", bad: true, code: prog(mk(ClassALU|OpMOD|SrcK, 0, 0, 1, 3), exit())},
		{name: "high-half mul", bad: true, code: prog(mk(ClassALU64|OpMUL|SrcX, 0, 1, 32, 0), exit())},
		{name: "dst above 10 aliasing r10", bad: true, code: prog(mk(ClassALU64|OpMOV|SrcK, 26, 0, 0, 1), exit())},
		{name: "ldx dst aliasing r10", bad: true, code: prog(mk(ClassLDX|ModeMEM|SizeDW, 26, RegFP, -8, 0), exit())},
	})
}

func TestSocketLoads(t *testing.T) {
	cx := newFakeCtx(0)
	cx.fields[fSk] = 1
	cx.fields[fSockMark] = 0x11223344
	sk := ctxld(SizeW, 2, 1, 0, fSk, ctx.SockCommon, 0)
	runMemCases(t, cx, []memCase{
		{name: "load through the socket", want: 0x11223344, code: prog(sk, ctxld(SizeW, 0, 2, 0, fSockMark, ctx.Scalar, 0), exit())},
		{name: "narrow load through the socket", want: 0x22, code: prog(sk, ctxld(SizeB, 0, 2, 2, fSockMark, ctx.Scalar, 2), exit())},
		{name: "socket pointer without a field", bad: true, code: prog(sk, ldx(SizeW, 0, 2, 0), exit())},
		{name: "socket pointer is no memory on the stack", bad: true, code: prog(sk, stx(SizeDW, 2, RegFP, 0), mov64i(0, 0), exit())},
		{name: "non-NULL check", want: 1, code: prog(sk, mov64i(0, 0), jmpi(OpJEQ, 2, 0, 1), mov64i(0, 1), exit())},
	})
	cx.fields[fSk] = 0
	runMemCases(t, cx, []memCase{
		{name: "NULL socket is scalar 0", want: 0, code: prog(sk, mov64i(0, 1), jmpi(OpJNE, 2, 0, 1), mov64i(0, 0), exit())},
		{name: "load through a NULL socket", bad: true, code: prog(sk, ctxld(SizeW, 0, 2, 0, fSockMark, ctx.Scalar, 0), exit())},
	})
	// A context without LoadSock.
	cx.fields[fSk] = 1
	wantDefect(t, "no SockContext", prog(sk, ctxld(SizeW, 0, 2, 0, fSockMark, ctx.Scalar, 0), exit()), noSockCtx{cx})
}

// noSockCtx hides LoadSock.
type noSockCtx struct{ c *fakeCtx }

func (n noSockCtx) Load(f ctx.FieldID) uint64          { return n.c.Load(f) }
func (n noSockCtx) Store(f ctx.FieldID, v uint64) bool { return n.c.Store(f, v) }
func (n noSockCtx) Packet() []byte                     { return n.c.Packet() }

func TestNarrowContextStoreMerges(t *testing.T) {
	cx := newFakeCtx(0)
	cx.fields[fMark] = 0x11223344
	st := ctxst(SizeB, 1, 2, 0, fMark)
	st.Aux.CtxShift = 1
	wantRet(t, "byte at shift 1", prog(mov64i(2, 0xaa), st, mov64i(0, 0), exit()), cx, 0)
	if got := cx.fields[fMark]; got != 0x1122aa44 {
		t.Errorf("merged field %#x, want 0x1122aa44", got)
	}
	h := ctxst(SizeH, 1, 2, 0, fMark)
	h.Aux.CtxShift = 2
	wantRet(t, "half at shift 2", prog(mov64i(2, 0x5566), h, mov64i(0, 0), exit()), cx, 0)
	if got := cx.fields[fMark]; got != 0x5566aa44 {
		t.Errorf("merged field %#x, want 0x5566aa44", got)
	}
	wantRet(t, "word", prog(mov64i(2, 0x7), ctxst(SizeW, 1, 2, 0, fMark), mov64i(0, 0), exit()), cx, 0)
	if got := cx.fields[fMark]; got != 7 {
		t.Errorf("word store left %#x", got)
	}
}

func TestDirectValueInALoop(t *testing.T) {
	// More executions than the region table has entries: the loads share a
	// region.
	m := newFakeMap(16, 0)
	c := prog(mov64i(6, 0), ldmapval(0, 0, 8), alu64i(OpADD, 6, 1), jmpi(OpJLT, 6, 70000, -4), mov64r(0, 6), exit())
	c.Maps = []maps.Map{m}
	wantRet(t, "loop", c, nil, 70000)
}

func TestNoAllocationsPerRun(t *testing.T) {
	cx := newFakeCtx(64)
	cpus := NewCPUSlots(4)
	filter := prog(
		ctxld(SizeW, 2, 1, 0, fData, ctx.Packet, 0),
		ctxld(SizeW, 3, 1, 4, fDataEnd, ctx.PacketEnd, 0),
		mov64r(4, 2), alu64i(OpADD, 4, 14),
		jmpr(OpJGT, 4, 3, 3),
		ldx(SizeB, 5, 2, 9),
		mov64i(0, 1),
		jmpi(OpJEQ, 5, 6, 1),
		mov64i(0, 0),
		exit())

	m := newFakeMap(16, 0)
	update := prog(st(SizeW, RegFP, -4, 0), ldmap(1, 0), stackPtr(2, -4), call(protoLookupNoAlloc),
		jmpi(OpJEQ, 0, 0, 3), mov64i(1, 1), xadd(SizeDW, 0, 1, 0), mov64i(0, 0), exit())
	update.Maps = []maps.Map{m}

	for name, c := range map[string]*Code{"filter": filter, "map update": update} {
		if got := testing.AllocsPerRun(200, func() {
			if _, err := Run(c, cx, cpus); err != nil {
				t.Fatal(err)
			}
		}); got != 0 {
			t.Errorf("%s: %v allocations per run, want 0", name, got)
		}
	}
}
