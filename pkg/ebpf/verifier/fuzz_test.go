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

package verifier

// FuzzVerifyInterp is the verifier-against-interpreter gate of ADR 0079: a
// program that Verify accepts must never make the interpreter report a
// defect, or write outside the memory it was given (guard words around map
// values, the packet and ring records). The input is a program type, the
// maps the program uses and its instructions; the seeds are accepted cases
// of the corpus and the census programs.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"sync"
	"testing"
	"unsafe"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/ctx"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
	"gvisor.dev/gvisor/pkg/ebpf/verifier/selftest"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// The ten program types that have a context table, and the map types the
// fuzzer creates.
var (
	fuzzProgTypes = []linux.BPFProgramType{
		linux.BPF_PROG_TYPE_SOCKET_FILTER, linux.BPF_PROG_TYPE_SCHED_CLS, linux.BPF_PROG_TYPE_SCHED_ACT,
		linux.BPF_PROG_TYPE_CGROUP_SKB, linux.BPF_PROG_TYPE_XDP, linux.BPF_PROG_TYPE_CGROUP_SOCK,
		linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR, linux.BPF_PROG_TYPE_CGROUP_SOCKOPT,
		linux.BPF_PROG_TYPE_KPROBE, linux.BPF_PROG_TYPE_TRACEPOINT,
	}
	fuzzMapTypes = []linux.BPFMapType{
		linux.BPF_MAP_TYPE_ARRAY, linux.BPF_MAP_TYPE_HASH, linux.BPF_MAP_TYPE_PERCPU_ARRAY,
		linux.BPF_MAP_TYPE_PERCPU_HASH, linux.BPF_MAP_TYPE_DEVMAP_HASH, linux.BPF_MAP_TYPE_RINGBUF,
	}
)

const (
	fuzzHeader   = 4 // program type, attach type, flags, map count
	fuzzMapBytes = 8 // type, key size, value size (2), max entries (2), flags (2)
	fuzzMaxMaps  = 8
	fuzzMaxSlots = 2048
	guardWords   = 4
	guardWord    = 0xDEADBEEFCAFEF00D
	guardLen     = 64
	ringData     = 4096
)

// fuzzBase is the part of maps.Map the run does not use.
type fuzzBase struct{ spec maps.Spec }

func (b *fuzzBase) Spec() maps.Spec                          { return b.spec }
func (b *fuzzBase) Flags() uint32                            { return b.spec.Flags }
func (b *fuzzBase) ValueSizeUser() uint32                    { return b.spec.ValueSize }
func (b *fuzzBase) Lookup(key, value []byte, f uint64) error { return linuxerr.EINVAL }
func (b *fuzzBase) Update(key, value []byte, f uint64) error { return linuxerr.EINVAL }
func (b *fuzzBase) Delete(key []byte) error                  { return linuxerr.EINVAL }
func (b *fuzzBase) NextKey(key, next []byte) error           { return linuxerr.EINVAL }
func (b *fuzzBase) MemoryUsage() uint64                      { return 0 }
func (b *fuzzBase) Release()                                 {}

// fuzzMap is a table map of one entry (key all zero), its value between guard
// words.
type fuzzMap struct {
	fuzzBase
	words []uint64
}

func newFuzzMap(spec maps.Spec) *fuzzMap {
	n := (int(spec.ValueSize) + 7) / 8
	m := &fuzzMap{fuzzBase: fuzzBase{spec}, words: make([]uint64, guardWords+n+guardWords)}
	for i := 0; i < guardWords; i++ {
		m.words[i] = guardWord
		m.words[len(m.words)-1-i] = guardWord
	}
	return m
}

func (m *fuzzMap) LookupProg(key []byte, cpu int) []byte {
	// An array has a value for each key below max_entries (the verifier
	// elides the null check for them); all of them share the one buffer.
	if (m.spec.Type == linux.BPF_MAP_TYPE_ARRAY || m.spec.Type == linux.BPF_MAP_TYPE_PERCPU_ARRAY) && len(key) == 4 {
		if binary.LittleEndian.Uint32(key) >= m.spec.MaxEntries {
			return nil
		}
		return unsafe.Slice((*byte)(unsafe.Pointer(&m.words[guardWords])), m.spec.ValueSize)
	}
	for _, b := range key {
		if b != 0 {
			return nil
		}
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(&m.words[guardWords])), m.spec.ValueSize)
}

func (m *fuzzMap) UpdateProg(key, value []byte, flags uint64, cpu int) error { return linuxerr.EINVAL }
func (m *fuzzMap) DeleteProg(key []byte) error                               { return linuxerr.EINVAL }

func (m *fuzzMap) check() error {
	for i := 0; i < guardWords; i++ {
		if m.words[i] != guardWord || m.words[len(m.words)-1-i] != guardWord {
			return fmt.Errorf("guard word %d of a map value overwritten", i)
		}
	}
	return nil
}

// fuzzRing is a ring buffer with guard bytes around its data.
type fuzzRing struct {
	fuzzBase
	raw      []byte
	next     uint64
	reserved int
	mu       sync.Mutex
}

func newFuzzRing(spec maps.Spec) *fuzzRing {
	r := &fuzzRing{fuzzBase: fuzzBase{spec}, raw: make([]byte, guardLen+ringData+guardLen)}
	for i := range r.raw {
		r.raw[i] = 0xEE
	}
	return r
}

func (r *fuzzRing) Reserve(size uint64) (maps.RingbufRecord, bool) {
	if size == 0 || size > 256 {
		return maps.RingbufRecord{}, false
	}
	rec := maps.RingbufRecord{Pos: r.next, Len: uint32(size)}
	r.next = (r.next + size + 7) &^ 7 % (ringData - 512)
	r.reserved++
	return rec, true
}

func (r *fuzzRing) Submit(rec maps.RingbufRecord, discard bool, flags uint64) { r.reserved-- }
func (r *fuzzRing) Readable() bool                                            { return false }
func (r *fuzzRing) SetNotify(f func())                                        {}

func (r *fuzzRing) at(rec maps.RingbufRecord, off uint32, n int) ([]byte, error) {
	if uint64(off)+uint64(n) > uint64(rec.Len) {
		return nil, linuxerr.EFAULT
	}
	base := guardLen + int(rec.Pos) + int(off)
	return r.raw[base : base+n], nil
}

func (r *fuzzRing) RecordRead(rec maps.RingbufRecord, off uint32, buf []byte) error {
	b, err := r.at(rec, off, len(buf))
	if err == nil {
		copy(buf, b)
	}
	return err
}

func (r *fuzzRing) RecordWrite(rec maps.RingbufRecord, off uint32, buf []byte) error {
	b, err := r.at(rec, off, len(buf))
	if err == nil {
		copy(b, buf)
	}
	return err
}

func (r *fuzzRing) check() error {
	for i := 0; i < guardLen; i++ {
		if r.raw[i] != 0xEE || r.raw[len(r.raw)-1-i] != 0xEE {
			return fmt.Errorf("guard byte %d of the ring overwritten", i)
		}
	}
	return nil
}

// fuzzCtx is the context of any program type: the packet between guard bytes,
// and every field of the type's table. It implements the optional interfaces
// that the hooks implement.
type fuzzCtx struct {
	fields map[ctx.FieldID]*ctx.Field
	vals   map[ctx.FieldID]uint64
	raw    []byte
	pkt    []byte
	seed   uint64
	noSock bool
}

func newFuzzCtx(t *ctx.Table, pktLen int, seed uint64) *fuzzCtx {
	c := &fuzzCtx{fields: map[ctx.FieldID]*ctx.Field{}, vals: map[ctx.FieldID]uint64{}, seed: seed}
	for i := range t.Fields {
		c.fields[t.Fields[i].ID] = &t.Fields[i]
	}
	c.raw = make([]byte, guardLen+pktLen+guardLen)
	for i := range c.raw {
		c.raw[i] = 0xEE
	}
	c.pkt = c.raw[guardLen : guardLen+pktLen : guardLen+pktLen]
	for i := range c.pkt {
		c.pkt[i] = byte(i + 1)
	}
	return c
}

func (c *fuzzCtx) Load(id ctx.FieldID) uint64 {
	if v, ok := c.vals[id]; ok {
		return v
	}
	f := c.fields[id]
	if f == nil {
		return 0
	}
	switch f.Result {
	case ctx.Packet, ctx.PacketMeta:
		return 0
	case ctx.PacketEnd:
		return uint64(len(c.pkt))
	case ctx.SockCommon, ctx.Socket:
		if f.MaybeNull && c.noSock {
			return 0
		}
		return 1
	}
	return c.seed * (uint64(id) + 1) * 0x9e3779b97f4a7c15
}

func (c *fuzzCtx) Store(id ctx.FieldID, v uint64) bool {
	c.vals[id] = v
	return true
}

func (c *fuzzCtx) Packet() []byte                 { return c.pkt }
func (c *fuzzCtx) LoadSock(id ctx.FieldID) uint64 { return c.seed + uint64(id) }
func (c *fuzzCtx) SocketCookie() uint64           { return 42 }
func (c *fuzzCtx) SocketUID() (uint32, bool)      { return 1000, !c.noSock }
func (c *fuzzCtx) CurrentTask() (uint32, uint32, uint32, uint32, bool) {
	return 1, 1, 0, 0, !c.noSock
}
func (c *fuzzCtx) MonotonicNS() uint64 { return 1 << 40 }
func (c *fuzzCtx) BootNS() uint64      { return 1 << 41 }

func (c *fuzzCtx) MACHeader() ([]byte, bool) { return c.pkt, len(c.pkt) > 0 }
func (c *fuzzCtx) NetworkHeader() ([]byte, bool) {
	if len(c.pkt) < 4 {
		return nil, false
	}
	return c.pkt[4:], true
}

func (c *fuzzCtx) check() error {
	for i := 0; i < guardLen; i++ {
		if c.raw[i] != 0xEE || c.raw[len(c.raw)-1-i] != 0xEE {
			return fmt.Errorf("guard byte %d of the packet overwritten", i)
		}
	}
	return nil
}

// loaderCtx adds ebpf.PacketLoader: the negative offsets are relative to a
// network header at byte 4.
type loaderCtx struct{ *fuzzCtx }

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

// validMapSpec is whether MAP_CREATE accepts spec (maps.New, for a map of at
// most 16 entries: the entry count decides nothing else).
func validMapSpec(spec maps.Spec) bool {
	spec.MaxEntries = min(spec.MaxEntries, 16)
	m, err := maps.New(spec, maps.Env{
		NCPU:     4,
		Charge:   func(uint64) error { return nil },
		Uncharge: func(uint64) {},
	})
	if err != nil {
		return false
	}
	m.Release()
	return true
}

// fuzzDecode builds the request, and the run's maps, from an input.
func fuzzDecode(in []byte) (req *Request, ms []maps.Map, flags byte, ok bool) {
	if len(in) < fuzzHeader {
		return nil, nil, 0, false
	}
	typ := fuzzProgTypes[int(in[0])%len(fuzzProgTypes)]
	attach := in[1]
	flags = in[2]
	n := int(in[3]) % (fuzzMaxMaps + 1)
	in = in[fuzzHeader:]
	if len(in) < n*fuzzMapBytes {
		return nil, nil, 0, false
	}
	for i := 0; i < n; i++ {
		b := in[i*fuzzMapBytes:]
		spec := maps.Spec{
			Type:       fuzzMapTypes[int(b[0])%len(fuzzMapTypes)],
			KeySize:    uint32(b[1]),
			ValueSize:  uint32(binary.LittleEndian.Uint16(b[2:])),
			MaxEntries: uint32(binary.LittleEndian.Uint16(b[4:])),
			Flags:      uint32(binary.LittleEndian.Uint16(b[6:])),
		}
		if spec.Type == linux.BPF_MAP_TYPE_RINGBUF {
			spec.KeySize, spec.ValueSize, spec.MaxEntries = 0, 0, ringData
			ms = append(ms, newFuzzRing(spec))
			continue
		}
		spec.ValueSize %= 1024
		if !validMapSpec(spec) {
			return nil, nil, 0, false
		}
		ms = append(ms, newFuzzMap(spec))
	}
	in = in[n*fuzzMapBytes:]
	slots := min(len(in)/8, fuzzMaxSlots)
	insns := make([]linux.EBPFInstruction, slots)
	for i := range insns {
		b := in[i*8:]
		insns[i] = linux.EBPFInstruction{Code: b[0], Registers: b[1],
			Offset: int16(binary.LittleEndian.Uint16(b[2:])), Immediate: int32(binary.LittleEndian.Uint32(b[4:]))}
	}
	req = &Request{
		Type:           typ,
		ExpectedAttach: linux.BPFAttachType(attach),
		Insns:          insns,
		GPL:            flags&0x80 != 0,
		NCPU:           4,
		MapByFD: func(fd int32) (maps.Map, error) {
			if fd < 0 || int(fd) >= len(ms) {
				return nil, linuxerr.EBADF
			}
			return ms[fd], nil
		},
	}
	return req, ms, flags, true
}

var fuzzCPUs = ebpf.NewCPUSlots(2)

// What fuzzOne did with an input.
const (
	fuzzInvalid  = iota // not a decodable input
	fuzzRejected        // Verify rejected it
	fuzzNotRun          // accepted, but no hook runs it
	fuzzRan             // accepted and run
)

// fuzzOne verifies an input and, if it verifies, runs it.
func fuzzOne(t testing.TB, in []byte) int {
	req, ms, flags, ok := fuzzDecode(in)
	if !ok {
		return fuzzInvalid
	}
	res, _, err := Verify(req)
	if err != nil {
		return fuzzRejected
	}
	switch req.Type {
	case linux.BPF_PROG_TYPE_KPROBE, linux.BPF_PROG_TYPE_TRACEPOINT:
		return fuzzNotRun // never attached (ADR 0079): their context has no fields to load
	}
	for i := range res.Code.Insns {
		if h := res.Code.Insns[i].Aux.Helper; h != nil && h.Run == nil {
			return fuzzNotRun // a helper with no body aborts the run by design
		}
	}
	// flags: packet length / 2, ebpf.PacketLoader, no socket, GPL.
	cx := newFuzzCtx(ctx.Lookup(req.Type), int(flags&0x1f)*2, uint64(in[1])+1)
	cx.noSock = flags&0x40 != 0
	var cxi ctx.Context = cx
	if flags&0x20 != 0 {
		cxi = loaderCtx{cx}
	}
	_, err = ebpf.Run(res.Code, cxi, fuzzCPUs)
	// A loop that makes more trips than the budget of the interpreter allows
	// (a trip count of up to 2^32 is fine for the verifier), or a loop
	// without a trip count that gets may_goto in the kernel (Result.Guarded),
	// ends the run by that budget.
	var d *ebpf.Defect
	if (len(res.Guarded) > 0 || hasBackwardJump(res.Code.Insns)) &&
		errors.As(err, &d) && d.Reason == "instruction budget exhausted" {
		err = nil
	}
	if err != nil && !errors.Is(err, ebpf.ErrCtxStoreRefused) {
		t.Fatalf("verified program, interpreter error: %v\ninput %x", err, in)
	}
	if err := cx.check(); err != nil {
		t.Fatalf("%v\ninput %x", err, in)
	}
	for _, m := range ms {
		var err error
		switch m := m.(type) {
		case *fuzzMap:
			err = m.check()
		case *fuzzRing:
			if err = m.check(); err == nil && m.reserved != 0 {
				err = fmt.Errorf("%d ring reservations left behind", m.reserved)
			}
		}
		if err != nil {
			t.Fatalf("%v\ninput %x", err, in)
		}
	}
	return fuzzRan
}

// fuzzEncode is the input of a program with its maps.
func fuzzEncode(typ linux.BPFProgramType, attach uint32, flags byte, ms []selftest.Map, insns []linux.EBPFInstruction) ([]byte, bool) {
	ti := -1
	for i, p := range fuzzProgTypes {
		if p == typ {
			ti = i
		}
	}
	if ti < 0 || len(ms) > fuzzMaxMaps || len(insns) > fuzzMaxSlots || attach > 255 {
		return nil, false
	}
	out := []byte{byte(ti), byte(attach), flags | 0x80, byte(len(ms))}
	for _, m := range ms {
		mt := -1
		for i, p := range fuzzMapTypes {
			if uint32(p) == m.Type {
				mt = i
			}
		}
		if mt < 0 || m.KeySize > 255 || m.ValueSize > 1023 || m.MaxEntries > 65535 || m.Flags > 65535 {
			return nil, false
		}
		var b [fuzzMapBytes]byte
		b[0], b[1] = byte(mt), byte(m.KeySize)
		binary.LittleEndian.PutUint16(b[2:], uint16(m.ValueSize))
		binary.LittleEndian.PutUint16(b[4:], uint16(m.MaxEntries))
		binary.LittleEndian.PutUint16(b[6:], uint16(m.Flags))
		out = append(out, b[:]...)
	}
	for _, in := range insns {
		var b [8]byte
		b[0], b[1] = in.Code, in.Registers
		binary.LittleEndian.PutUint16(b[2:], uint16(in.Offset))
		binary.LittleEndian.PutUint32(b[4:], uint32(in.Immediate))
		out = append(out, b[:]...)
	}
	return out, true
}

// fuzzSeeds are accepted cases of the corpus (a sample of at most 300) and
// the census programs.
func fuzzSeeds(t testing.TB) [][]byte {
	var out [][]byte
	cases, err := selftest.Load()
	if err != nil {
		t.Fatal(err)
	}
	var acc []selftest.Case
	for _, c := range cases {
		if selftest.Classify(c) == "" && c.Expect == selftest.Accept {
			acc = append(acc, c)
		}
	}
	step := len(acc)/300 + 1
	for i := 0; i < len(acc); i += step {
		c := acc[i]
		slots, err := selftest.Decode(c.Insns)
		if err != nil {
			continue
		}
		insns := make([]linux.EBPFInstruction, len(slots))
		for k, s := range slots {
			insns[k] = linux.EBPFInstruction{Code: s.Code, Registers: s.Dst | s.Src<<4, Offset: s.Off, Immediate: s.Imm}
		}
		if in, ok := fuzzEncode(linux.BPFProgramType(c.ProgType), c.ExpectedAttach, uint8(i)&0x7f, c.Maps, insns); ok {
			out = append(out, in)
		}
	}
	cs := censusSeeds(t)
	t.Logf("seeds: %d corpus cases, %d census programs", len(out), len(cs))
	return append(out, cs...)
}

// censusSeeds are the census programs of 6.6.0, with the maps they use.
func censusSeeds(t testing.TB) [][]byte {
	c := loadCensus(t, kv(6, 6, 0))
	var out [][]byte
	for _, r := range c.results {
		if r.req == nil || r.badFD {
			continue
		}
		var ms []selftest.Map
		local := map[int32]int32{}
		insns := append([]linux.EBPFInstruction(nil), r.req.Insns...)
		for i := range insns {
			if insns[i].Code == ebpf.ClassLD|ebpf.ModeIMM|ebpf.SizeDW {
				if insns[i].Registers>>4 == ebpf.PseudoMapFD {
					fd := insns[i].Immediate
					if _, ok := local[fd]; !ok {
						s := c.fds[fd].Spec()
						local[fd] = int32(len(ms))
						ms = append(ms, selftest.Map{Type: uint32(s.Type), KeySize: s.KeySize,
							ValueSize: s.ValueSize, MaxEntries: s.MaxEntries, Flags: s.Flags})
					}
					insns[i].Immediate = local[fd]
				}
				i++
			}
		}
		if in, ok := fuzzEncode(r.req.Type, uint32(r.req.ExpectedAttach), 0x30, ms, insns); ok {
			out = append(out, in)
		}
	}
	return out
}

func FuzzVerifyInterp(f *testing.F) {
	for _, s := range fuzzSeeds(f) {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in []byte) { fuzzOne(t, in) })
}

// TestVerifyInterpRandomInputs feeds the fuzz body mutated seeds, so that go
// test covers it without -fuzz.
func TestVerifyInterpRandomInputs(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	seeds := fuzzSeeds(t)
	// How many of the unmutated seeds get to the interpreter, by type.
	var byStatus [4]int
	ran := map[linux.BPFProgramType]int{}
	for _, s := range seeds {
		st := fuzzOne(t, s)
		byStatus[st]++
		if st == fuzzRan {
			ran[fuzzProgTypes[int(s[0])%len(fuzzProgTypes)]]++
		}
	}
	t.Logf("%d seeds: %d invalid, %d rejected, %d accepted but not run, %d run (by program type: %v)",
		len(seeds), byStatus[fuzzInvalid], byStatus[fuzzRejected], byStatus[fuzzNotRun], byStatus[fuzzRan], ran)
	if byStatus[fuzzRan] == 0 || byStatus[fuzzInvalid] > len(seeds)/10 {
		t.Fatalf("the seeds do not reach the interpreter")
	}
	for i := 0; i < 20000; i++ {
		in := append([]byte(nil), seeds[rng.Intn(len(seeds))]...)
		for k := rng.Intn(4); k >= 0; k-- {
			in[rng.Intn(len(in))] = byte(rng.Intn(256))
		}
		fuzzOne(t, in)
	}
}

// hasBackwardJump reports whether the program has a loop.
func hasBackwardJump(insns []ebpf.Insn) bool {
	for i := range insns {
		c, op := insns[i].Op&7, insns[i].Op&0xf0
		if (c == ebpf.ClassJMP || c == ebpf.ClassJMP32) && op != ebpf.OpCALL && op != ebpf.OpEXIT &&
			insns[i].Off < 0 {
			return true
		}
	}
	return false
}
