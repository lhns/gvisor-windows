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
	"testing"
	"unsafe"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf/ctx"
	"gvisor.dev/gvisor/pkg/ebpf/helpers"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// A tiny assembler in the spirit of the kernel's BPF_MOV64_IMM macros. Every
// instruction is marked Seen, as the verifier would.

func mk(op, dst, src uint8, off int16, imm int32) Insn {
	return Insn{Op: op, Dst: dst, Src: src, Off: off, Imm: imm, Aux: Aux{Seen: true}}
}

func mov64i(d uint8, imm int32) Insn { return mk(ClassALU64|OpMOV|SrcK, d, 0, 0, imm) }
func mov64r(d, s uint8) Insn         { return mk(ClassALU64|OpMOV|SrcX, d, s, 0, 0) }
func mov32i(d uint8, imm int32) Insn { return mk(ClassALU|OpMOV|SrcK, d, 0, 0, imm) }
func mov32r(d, s uint8) Insn         { return mk(ClassALU|OpMOV|SrcX, d, s, 0, 0) }

func alu64i(op, d uint8, imm int32) Insn { return mk(ClassALU64|op|SrcK, d, 0, 0, imm) }
func alu64r(op, d, s uint8) Insn         { return mk(ClassALU64|op|SrcX, d, s, 0, 0) }
func alu32i(op, d uint8, imm int32) Insn { return mk(ClassALU|op|SrcK, d, 0, 0, imm) }
func alu32r(op, d, s uint8) Insn         { return mk(ClassALU|op|SrcX, d, s, 0, 0) }

func neg64(d uint8) Insn { return mk(ClassALU64|OpNEG, d, 0, 0, 0) }
func neg32(d uint8) Insn { return mk(ClassALU|OpNEG, d, 0, 0, 0) }

// endian is BPF_ENDIAN: to is EndToLE or EndToBE, bits 16, 32 or 64.
func endian(to, d uint8, bits int32) Insn { return mk(ClassALU|OpEND|to, d, 0, 0, bits) }

func jmpi(op, d uint8, imm int32, off int16) Insn   { return mk(ClassJMP|op|SrcK, d, 0, off, imm) }
func jmpr(op, d, s uint8, off int16) Insn           { return mk(ClassJMP|op|SrcX, d, s, off, 0) }
func jmp32i(op, d uint8, imm int32, off int16) Insn { return mk(ClassJMP32|op|SrcK, d, 0, off, imm) }
func jmp32r(op, d, s uint8, off int16) Insn         { return mk(ClassJMP32|op|SrcX, d, s, off, 0) }
func ja(off int16) Insn                             { return mk(ClassJMP|OpJA, 0, 0, off, 0) }
func exit() Insn                                    { return mk(ClassJMP|OpEXIT, 0, 0, 0, 0) }

func ldx(size, d, s uint8, off int16) Insn { return mk(ClassLDX|ModeMEM|size, d, s, off, 0) }
func stx(size, d, s uint8, off int16) Insn { return mk(ClassSTX|ModeMEM|size, d, s, off, 0) }
func st(size, d uint8, off int16, imm int32) Insn {
	return mk(ClassST|ModeMEM|size, d, 0, off, imm)
}
func xadd(size, d, s uint8, off int16) Insn { return mk(ClassSTX|ModeATOMIC|size, d, s, off, 0) }

// ctxld is a load through the context pointer in s that the verifier would
// have annotated with field f, result kind k and narrow-load shift.
func ctxld(size, d, s uint8, off int16, f ctx.FieldID, k ctx.Kind, shift uint8) Insn {
	i := ldx(size, d, s, off)
	i.Aux.CtxField, i.Aux.CtxKind, i.Aux.CtxShift = uint16(f), k, shift
	return i
}

func ctxst(size, d, s uint8, off int16, f ctx.FieldID) Insn {
	i := stx(size, d, s, off)
	i.Aux.CtxField = uint16(f)
	return i
}

func ldimm64(d uint8, v uint64) []Insn {
	first := mk(ClassLD|ModeIMM|SizeDW, d, 0, 0, int32(uint32(v)))
	first.Imm64 = v
	return []Insn{first, {Pad: true, Imm: int32(uint32(v >> 32))}}
}

// ldmap loads a pointer to Code.Maps[idx].
func ldmap(d uint8, idx int) []Insn {
	first := mk(ClassLD|ModeIMM|SizeDW, d, PseudoMapFD, 0, 0)
	first.Aux.MapIdx = uint16(idx + 1)
	return []Insn{first, {Pad: true}}
}

// ldmapval loads a pointer to byte off of key 0's value of Code.Maps[idx].
func ldmapval(d uint8, idx int, off int32) []Insn {
	first := mk(ClassLD|ModeIMM|SizeDW, d, PseudoMapValue, 0, 0)
	first.Aux.MapIdx = uint16(idx + 1)
	return []Insn{first, {Pad: true, Imm: off}}
}

func call(h *helpers.Proto) Insn {
	i := mk(ClassJMP|OpCALL, 0, 0, 0, 0)
	if h != nil {
		i.Imm = h.ID
	}
	i.Aux.Helper = h
	return i
}

func ldabs(size uint8, imm int32) Insn { return mk(ClassLD|ModeABS|size, 0, 0, 0, imm) }
func ldind(size, s uint8, imm int32) Insn {
	return mk(ClassLD|ModeIND|size, 0, s, 0, imm)
}

// prog assembles Insns and []Insns into Code.
func prog(parts ...any) *Code {
	c := &Code{}
	for _, p := range parts {
		switch v := p.(type) {
		case Insn:
			c.Insns = append(c.Insns, v)
		case []Insn:
			c.Insns = append(c.Insns, v...)
		case [][]Insn:
			for _, w := range v {
				c.Insns = append(c.Insns, w...)
			}
		default:
			panic("prog: bad part")
		}
	}
	return c
}

// stackPtr is "dst = r10 + off".
func stackPtr(dst uint8, off int32) []Insn {
	return []Insn{mov64r(dst, RegFP), alu64i(OpADD, dst, off)}
}

// Fake context.

const (
	fData     ctx.FieldID = 1  // pointer field: data (offset 0)
	fDataEnd  ctx.FieldID = 2  // pointer field: data_end (len)
	fMark     ctx.FieldID = 3  // scalar, read-write
	fLen      ctx.FieldID = 4  // scalar, read-only by convention
	fRefuse   ctx.FieldID = 5  // scalar whose Store is refused
	fSk       ctx.FieldID = 6  // pointer field: the socket (0 or 1)
	fSockMark ctx.FieldID = 20 // a field of the socket, through LoadSock
)

const guardLen = 64

type fakeCtx struct {
	fields map[ctx.FieldID]uint64
	raw    []byte // guard | packet | guard
	pkt    []byte
}

func newFakeCtx(pktLen int) *fakeCtx {
	f := &fakeCtx{fields: map[ctx.FieldID]uint64{}}
	f.raw = make([]byte, guardLen+pktLen+guardLen)
	for i := range f.raw {
		f.raw[i] = 0xEE
	}
	f.pkt = f.raw[guardLen : guardLen+pktLen : guardLen+pktLen]
	for i := range f.pkt {
		f.pkt[i] = byte(i + 1)
	}
	return f
}

func (f *fakeCtx) Load(id ctx.FieldID) uint64 {
	switch id {
	case fData:
		return 0
	case fDataEnd:
		return uint64(len(f.pkt))
	}
	return f.fields[id]
}

func (f *fakeCtx) Store(id ctx.FieldID, v uint64) bool {
	if id == fRefuse {
		return false
	}
	f.fields[id] = v
	return true
}

func (f *fakeCtx) Packet() []byte { return f.pkt }

// LoadSock makes fakeCtx a ctx.SockContext: Sock fields are ids 20 and up.
func (f *fakeCtx) LoadSock(id ctx.FieldID) uint64 { return f.fields[id] }

func (f *fakeCtx) checkGuards(t testing.TB) {
	t.Helper()
	for i := 0; i < guardLen; i++ {
		if f.raw[i] != 0xEE || f.raw[len(f.raw)-1-i] != 0xEE {
			t.Fatalf("packet guard byte %d overwritten", i)
		}
	}
}

// loaderCtx adds PacketLoader: offsets below zero are relative to a fake
// network header at byte 4, as SKF_NET_OFF is.
type loaderCtx struct{ *fakeCtx }

const skfNetOff = -0x100000

func (l loaderCtx) LoadPacket(off int32, buf []byte) bool {
	o := int64(off)
	if o < 0 {
		if o < skfNetOff {
			return false
		}
		o = o - skfNetOff + 4
	}
	if o+int64(len(buf)) > int64(len(l.pkt)) {
		return false
	}
	copy(buf, l.pkt[o:])
	return true
}

// Fake maps.

type fakeBase struct {
	spec  maps.Spec
	flags uint32
}

func (b *fakeBase) Spec() maps.Spec                          { return b.spec }
func (b *fakeBase) Flags() uint32                            { return b.flags }
func (b *fakeBase) ValueSizeUser() uint32                    { return b.spec.ValueSize }
func (b *fakeBase) Lookup(key, value []byte, f uint64) error { return linuxerr.EINVAL }
func (b *fakeBase) Update(key, value []byte, f uint64) error { return linuxerr.EINVAL }
func (b *fakeBase) Delete(key []byte) error                  { return linuxerr.EINVAL }
func (b *fakeBase) NextKey(key, next []byte) error           { return linuxerr.EINVAL }
func (b *fakeBase) MemoryUsage() uint64                      { return 0 }
func (b *fakeBase) Release()                                 {}

const guardWords = 4
const guardWord = 0xDEADBEEFCAFEF00D

// fakeMap is a one-entry array (key 0) whose value has guard words around it.
type fakeMap struct {
	fakeBase
	words []uint64
	n     int
}

func newFakeMap(valueSize int, flags uint32) *fakeMap {
	vw := (valueSize + 7) / 8
	m := &fakeMap{words: make([]uint64, guardWords+vw+guardWords), n: valueSize}
	for i := 0; i < guardWords; i++ {
		m.words[i] = guardWord
		m.words[len(m.words)-1-i] = guardWord
	}
	m.spec = maps.Spec{Type: linux.BPF_MAP_TYPE_ARRAY, KeySize: 4, ValueSize: uint32(valueSize), MaxEntries: 1, Flags: flags}
	m.flags = flags
	return m
}

func (m *fakeMap) value() []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(&m.words[guardWords])), m.n)
}

func (m *fakeMap) LookupProg(key []byte, cpu int) []byte {
	if len(key) != 4 || binary.NativeEndian.Uint32(key) != 0 {
		return nil
	}
	return m.value()
}

func (m *fakeMap) UpdateProg(key, value []byte, flags uint64, cpu int) error {
	return linuxerr.EINVAL
}
func (m *fakeMap) DeleteProg(key []byte) error { return linuxerr.EINVAL }

func (m *fakeMap) checkGuards(t testing.TB) {
	t.Helper()
	for i := 0; i < guardWords; i++ {
		if m.words[i] != guardWord || m.words[len(m.words)-1-i] != guardWord {
			t.Fatalf("map value guard word %d overwritten", i)
		}
	}
}

// fakeRing is a ring buffer whose records are 8-aligned slices of data, with
// guard bytes around.
type fakeRing struct {
	fakeBase
	raw       []byte
	next      uint64
	reserved  int
	submitted int
	discarded int
}

const fakeRingData = 2048

func newFakeRing() *fakeRing {
	r := &fakeRing{raw: make([]byte, guardLen+fakeRingData+guardLen)}
	for i := range r.raw {
		r.raw[i] = 0xEE
	}
	r.spec = maps.Spec{Type: linux.BPF_MAP_TYPE_RINGBUF, MaxEntries: fakeRingData}
	return r
}

func (r *fakeRing) Reserve(size uint64) (maps.RingbufRecord, bool) {
	if size == 0 || size > 256 {
		return maps.RingbufRecord{}, false
	}
	rec := maps.RingbufRecord{Pos: r.next, Len: uint32(size)}
	r.next = (r.next + size + 7) &^ 7 % (fakeRingData - 512)
	r.reserved++
	return rec, true
}

func (r *fakeRing) Submit(rec maps.RingbufRecord, discard bool, flags uint64) {
	r.reserved--
	if discard {
		r.discarded++
	} else {
		r.submitted++
	}
}

func (r *fakeRing) Readable() bool     { return r.submitted > 0 }
func (r *fakeRing) SetNotify(f func()) {}

func (r *fakeRing) at(rec maps.RingbufRecord, off uint32, n int) ([]byte, error) {
	if uint64(off)+uint64(n) > uint64(rec.Len) {
		return nil, linuxerr.EFAULT
	}
	base := guardLen + int(rec.Pos) + int(off)
	return r.raw[base : base+n], nil
}

func (r *fakeRing) RecordRead(rec maps.RingbufRecord, off uint32, buf []byte) error {
	b, err := r.at(rec, off, len(buf))
	if err != nil {
		return err
	}
	copy(buf, b)
	return nil
}

func (r *fakeRing) RecordWrite(rec maps.RingbufRecord, off uint32, buf []byte) error {
	b, err := r.at(rec, off, len(buf))
	if err != nil {
		return err
	}
	copy(b, buf)
	return nil
}

func (r *fakeRing) checkGuards(t testing.TB) {
	t.Helper()
	for i := 0; i < guardLen; i++ {
		if r.raw[i] != 0xEE || r.raw[len(r.raw)-1-i] != 0xEE {
			t.Fatalf("ring guard byte %d overwritten", i)
		}
	}
}

// Fake helpers: bodies that use every part of helpers.Env.

var noAllocKey [8]byte

var (
	// r1 = map, r2 = &key: returns the value pointer or NULL.
	protoLookup = &helpers.Proto{ID: 1, Name: "t_lookup", Run: func(env helpers.Env, a [5]helpers.Value) (helpers.Value, bool) {
		m, ok := env.Map(a[0])
		if !ok {
			return helpers.Value{}, false
		}
		pm, ok := m.(maps.ProgMap)
		if !ok {
			return helpers.Value{}, false
		}
		key := make([]byte, pm.Spec().KeySize)
		if !env.Read(a[1], key) {
			return helpers.Value{}, false
		}
		mem := pm.LookupProg(key, env.CPU())
		if mem == nil {
			return helpers.Value{}, true
		}
		return env.MapValue(m, mem), true
	}}

	// protoLookupNoAlloc is protoLookup without the per-call key buffer (for
	// the allocation test, which runs single-threaded).
	protoLookupNoAlloc = &helpers.Proto{ID: 12, Name: "t_lookup_noalloc", Run: func(env helpers.Env, a [5]helpers.Value) (helpers.Value, bool) {
		m, ok := env.Map(a[0])
		if !ok {
			return helpers.Value{}, false
		}
		pm := m.(maps.ProgMap)
		if !env.Read(a[1], noAllocKey[:4]) {
			return helpers.Value{}, false
		}
		mem := pm.LookupProg(noAllocKey[:4], env.CPU())
		if mem == nil {
			return helpers.Value{}, true
		}
		return env.MapValue(m, mem), true
	}}

	// r1 = ring, r2 = size: returns the record or NULL.
	protoReserve = &helpers.Proto{ID: 2, Name: "t_reserve", Run: func(env helpers.Env, a [5]helpers.Value) (helpers.Value, bool) {
		m, ok := env.Map(a[0])
		if !ok {
			return helpers.Value{}, false
		}
		rb, ok := m.(maps.Ringbuf)
		if !ok {
			return helpers.Value{}, false
		}
		rec, ok := rb.Reserve(a[1].Val)
		if !ok {
			return helpers.Value{}, true
		}
		return env.Reserved(rb, rec), true
	}}

	// r1 = record.
	protoSubmit  = ringEnd(3, "t_submit", false)
	protoDiscard = ringEnd(4, "t_discard", true)

	// r1 = ptr, r2 = n: writes n bytes of 0xAA through the pointer.
	protoWrite = &helpers.Proto{ID: 5, Name: "t_write", Run: func(env helpers.Env, a [5]helpers.Value) (helpers.Value, bool) {
		// Unverified programs (FuzzInterp) pass any n; no region is this big.
		if a[1].Val > 1<<20 {
			return helpers.Value{}, false
		}
		buf := make([]byte, a[1].Val)
		for i := range buf {
			buf[i] = 0xAA
		}
		return helpers.Value{}, env.Write(a[0], buf)
	}}

	// returns the CPU slot.
	protoCPU = &helpers.Proto{ID: 6, Name: "t_cpu", Run: func(env helpers.Env, a [5]helpers.Value) (helpers.Value, bool) {
		return helpers.Value{Val: uint64(env.CPU())}, true
	}}

	// r1 = ptr, r2 = n: returns the sum of the n bytes read through the pointer.
	protoRead = &helpers.Proto{ID: 7, Name: "t_read", Run: func(env helpers.Env, a [5]helpers.Value) (helpers.Value, bool) {
		// As t_write: no region is this big.
		if a[1].Val > 1<<20 {
			return helpers.Value{}, false
		}
		buf := make([]byte, a[1].Val)
		if !env.Read(a[0], buf) {
			return helpers.Value{}, false
		}
		var sum uint64
		for _, b := range buf {
			sum += uint64(b)
		}
		return helpers.Value{Val: sum}, true
	}}

	// returns a pointer to a region that does not exist.
	protoBadRet = &helpers.Proto{ID: 8, Name: "t_badret", Run: func(env helpers.Env, a [5]helpers.Value) (helpers.Value, bool) {
		return helpers.Value{Val: 0, Kind: ctx.MapValue, Region: 999}, true
	}}

	// reports a failed run-time check.
	protoFail = &helpers.Proto{ID: 9, Name: "t_fail", Run: func(env helpers.Env, a [5]helpers.Value) (helpers.Value, bool) {
		return helpers.Value{}, false
	}}

	// has no body.
	protoNoBody = &helpers.Proto{ID: 10, Name: "t_nobody"}

	// returns its first argument (as the interpreter passes it).
	protoEcho = &helpers.Proto{ID: 11, Name: "t_echo", Run: func(env helpers.Env, a [5]helpers.Value) (helpers.Value, bool) {
		return helpers.Value{Val: a[0].Val}, true
	}}

	allProtos = []*helpers.Proto{protoLookup, protoReserve, protoSubmit, protoDiscard, protoWrite, protoCPU, protoRead, protoBadRet, protoFail, protoNoBody, protoEcho}
)

func ringEnd(id int32, name string, discard bool) *helpers.Proto {
	return &helpers.Proto{ID: id, Name: name, Run: func(env helpers.Env, a [5]helpers.Value) (helpers.Value, bool) {
		rb, rec, ok := env.Record(a[0])
		if !ok {
			return helpers.Value{}, false
		}
		rb.Submit(rec, discard, 0)
		return helpers.Value{}, env.Release(a[0])
	}}
}

// Running.

var testCPUs = NewCPUSlots(4)

func runProg(c *Code, cx ctx.Context) (uint64, error) { return Run(c, cx, testCPUs) }

func wantRet(t *testing.T, name string, c *Code, cx ctx.Context, want uint64) {
	t.Helper()
	got, err := runProg(c, cx)
	if err != nil {
		t.Errorf("%s: error %v, want %#x", name, err, want)
		return
	}
	if got != want {
		t.Errorf("%s: returned %#x, want %#x", name, got, want)
	}
}

func wantDefect(t *testing.T, name string, c *Code, cx ctx.Context) {
	t.Helper()
	before := DefectCount()
	got, err := runProg(c, cx)
	if !errors.Is(err, ErrDefect) {
		t.Errorf("%s: got (%#x, %v), want a defect", name, got, err)
		return
	}
	if DefectCount() <= before {
		t.Errorf("%s: the defect was not counted", name)
	}
}
