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

// FuzzUnverified runs programs the verifier never saw, or rejected, in the
// interpreter: the interpreter checks every access itself (ebpf.Aux says
// which accessor to use, never that an access is safe), so raw instruction
// streams with random Aux, the real helpers, the six real map types (the ring
// buffer on guarded safemem blocks), every context kind and random CPU slots
// must not panic, touch memory outside its regions, or run past the budget.
// Defects are fine.
//
// Input: byte 0 = program type (low nibble) and CPU slot count (high nibble),
// 1 = attach type, 2 = flags (as fuzzDecode), 3 = map count, then 8 bytes per
// map (as fuzzDecode, sizes clamped to what maps.New takes), then 12 bytes
// per instruction slot: the raw instruction and 4 bytes of Aux.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"testing"
	"unsafe"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/ctx"
	"gvisor.dev/gvisor/pkg/ebpf/helpers"
	"gvisor.dev/gvisor/pkg/ebpf/internal/testonly"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
	"gvisor.dev/gvisor/pkg/safemem"
)

const (
	unvSlotBytes = 12
	unvMaxSlots  = 256
	unvGuard     = 0xAA
)

// unvRing is ring buffer memory on guarded blocks.
type unvRing struct {
	guards [][]byte
}

func (u *unvRing) block(n int) []byte {
	all := make([]uint64, (n+2*unvGuardLen+7)/8)
	b := unsafeBytes(all)
	for i := range b {
		b[i] = unvGuard
	}
	u.guards = append(u.guards, b[:unvGuardLen], b[unvGuardLen+n:])
	for i := unvGuardLen; i < unvGuardLen+n; i++ {
		b[i] = 0
	}
	return b[unvGuardLen : unvGuardLen+n : unvGuardLen+n]
}

func (u *unvRing) alloc(dataSize uint64) (maps.RingbufMemory, error) {
	cons, prod := u.block(4096), u.block(4096)
	// Data in blocks of one page: records never straddle a block, the ring
	// handles the wrap between them.
	var blks []safemem.Block
	for left := dataSize; left > 0; left -= 4096 {
		blks = append(blks, safemem.BlockFromSafeSlice(u.block(4096)))
	}
	return maps.RingbufMemory{
		Consumer: safemem.BlockFromSafeSlice(cons),
		Producer: safemem.BlockFromSafeSlice(prod),
		Data:     safemem.BlockSeqFromSlice(blks),
		Release:  func() {},
	}, nil
}

const unvGuardLen = 64

func (u *unvRing) check() error {
	for i, g := range u.guards {
		for j, v := range g {
			if v != unvGuard {
				return fmt.Errorf("ring guard %d byte %d overwritten", i, j)
			}
		}
	}
	return nil
}

// unvSpec is the map spec of 8 input bytes that maps.New takes (or false).
func unvSpec(b []byte) maps.Spec {
	typ := fuzzMapTypes[int(b[0])%len(fuzzMapTypes)]
	s := maps.Spec{Type: typ, KeySize: 4, ValueSize: uint32(b[2]%64) + 1, MaxEntries: uint32(b[4]%16) + 1}
	// Only the access flags: the others only make MAP_CREATE fail.
	s.Flags = uint32(binary.LittleEndian.Uint16(b[6:])) & (linux.BPF_F_RDONLY_PROG | linux.BPF_F_WRONLY_PROG)
	switch typ {
	case linux.BPF_MAP_TYPE_HASH, linux.BPF_MAP_TYPE_PERCPU_HASH:
		s.KeySize = uint32(b[1]%16) + 1
	case linux.BPF_MAP_TYPE_DEVMAP_HASH:
		s.ValueSize = 4
		s.Flags = 0
	case linux.BPF_MAP_TYPE_RINGBUF:
		s.KeySize, s.ValueSize, s.Flags = 0, 0, 0
		s.MaxEntries = 4096 << (b[4] & 1)
	}
	return s
}

func unvOne(t testing.TB, in []byte) {
	if len(in) < fuzzHeader {
		return
	}
	typ := fuzzProgTypes[int(in[0]&0xf)%len(fuzzProgTypes)]
	nslots := 1 + int(in[0]>>4)%4
	attach := linux.BPFAttachType(in[1])
	flags := in[2]
	n := int(in[3]) % (fuzzMaxMaps + 1)
	seed := uint64(in[1]) + 1
	in = in[fuzzHeader:]
	if len(in) < n*fuzzMapBytes {
		return
	}

	ring := &unvRing{}
	env := maps.Env{
		NCPU:         4,
		Charge:       func(uint64) error { return nil },
		Uncharge:     func(uint64) {},
		AllocRingbuf: ring.alloc,
		NetDevExists: func(int32) bool { return true },
	}
	var ms []maps.Map
	defer func() {
		for _, m := range ms {
			m.Release()
		}
	}()
	for i := 0; i < n; i++ {
		m, err := maps.New(unvSpec(in[i*fuzzMapBytes:]), env)
		if err != nil {
			continue
		}
		ms = append(ms, m)
	}
	in = in[n*fuzzMapBytes:]

	slots := min(len(in)/unvSlotBytes, unvMaxSlots)
	raw := make([]linux.EBPFInstruction, slots)
	for i := range raw {
		b := in[i*unvSlotBytes:]
		raw[i] = linux.EBPFInstruction{Code: b[0], Registers: b[1],
			Offset: int16(binary.LittleEndian.Uint16(b[2:])), Immediate: int32(binary.LittleEndian.Uint32(b[4:]))}
	}
	insns, err := ebpf.Decode(raw)
	if err != nil {
		return
	}
	tbl := ctx.Lookup(typ)
	for i := range insns {
		a := in[i*unvSlotBytes+8:]
		x := &insns[i].Aux
		x.Seen = a[0]&1 == 0
		x.CtxKind = ctx.Kind(a[0] >> 1 & 0xf % 11)
		x.CtxShift = a[0] >> 5
		switch {
		case a[1] == 0:
		case a[1]&0x80 == 0 && len(tbl.Fields) == 0:
		case a[1]&0x80 != 0:
			x.CtxField = uint16(a[1] & 0x7f) // possibly not a field of the table
		default:
			x.CtxField = uint16(tbl.Fields[int(a[1]-1)%len(tbl.Fields)].ID)
		}
		x.Helper = helpers.Lookup(int32(a[2]), typ, attach)
		x.MapIdx = uint16(a[3]) % uint16(len(ms)+3)
	}
	code := &ebpf.Code{
		Type: typ, ExpectedAttach: attach, Insns: insns, Maps: ms,
		DirectPacketAccess: flags&2 != 0, PacketWrite: flags&4 != 0, UsesOptval: flags&8 != 0,
	}

	cx := newFuzzCtx(tbl, int(flags&0x1f)*2, seed)
	cx.noSock = flags&0x40 != 0
	var cxi ctx.Context = cx
	if flags&0x20 != 0 {
		cxi = loaderCtx{cx}
	}
	_, executed, err := ebpf.RunUnrecovered(testonly.Token{}, code, cxi, ebpf.NewCPUSlots(nslots))
	var d *ebpf.Defect
	if err != nil && !errors.As(err, &d) && !errors.Is(err, ebpf.ErrCtxStoreRefused) {
		t.Fatalf("unexpected error %v\ninput %x", err, in)
	}
	if executed > ebpf.MaxRunInsns+16 {
		t.Fatalf("executed %d instructions, budget %d\ninput %x", executed, ebpf.MaxRunInsns, in)
	}
	if err := cx.check(); err != nil {
		t.Fatalf("%v\ninput %x", err, in)
	}
	if err := ring.check(); err != nil {
		t.Fatalf("%v\ninput %x", err, in)
	}
}

// unvEncode converts an input of FuzzVerifyInterp to this fuzzer's: the Aux of
// the verifier's result when it accepts (the interesting starting point), else
// every instruction seen with no Aux.
func unvEncode(in []byte) []byte {
	req, _, _, ok := fuzzDecode(in)
	if !ok {
		return nil
	}
	insns := req.Insns
	aux := make([][4]byte, len(insns))
	for i := range aux {
		aux[i] = [4]byte{0, 0, 0, 0}
	}
	if res, _, err := Verify(req); err == nil {
		tbl := ctx.Lookup(req.Type)
		for i, x := range res.Code.Insns {
			if i >= len(aux) || x.Pad {
				continue
			}
			var a [4]byte
			if !x.Aux.Seen {
				a[0] |= 1
			}
			a[0] |= uint8(x.Aux.CtxKind)<<1 | x.Aux.CtxShift<<5
			if x.Aux.CtxField != 0 {
				a[1] = 0x80 | uint8(x.Aux.CtxField&0x7f)
				for k := range tbl.Fields {
					if uint16(tbl.Fields[k].ID) == x.Aux.CtxField {
						a[1] = uint8(k + 1)
					}
				}
			}
			if x.Aux.Helper != nil {
				a[2] = uint8(x.Aux.Helper.ID)
			}
			a[3] = uint8(x.Aux.MapIdx)
			aux[i] = a
		}
	}
	out := append([]byte(nil), in[:fuzzHeader]...)
	out[0] = in[0]&0xf | 3<<4
	n := int(in[3]) % (fuzzMaxMaps + 1)
	for i := 0; i < n; i++ {
		// A seed's maps are of the fuzzDecode form: the type and the sizes
		// map over (unvSpec clamps them).
		out = append(out, in[fuzzHeader+i*fuzzMapBytes:fuzzHeader+(i+1)*fuzzMapBytes]...)
	}
	body := in[fuzzHeader+n*fuzzMapBytes:]
	for i := 0; i < len(insns); i++ {
		out = append(out, body[i*8:i*8+8]...)
		out = append(out, aux[i][:]...)
	}
	return out
}

func unvSeeds(t testing.TB) [][]byte {
	var out [][]byte
	for _, s := range fuzzSeeds(t) {
		if e := unvEncode(s); e != nil {
			out = append(out, e)
		}
	}
	// Raw streams: noise that decodes, helper calls on every id, a jump loop.
	rng := rand.New(rand.NewSource(7))
	for i := 0; i < 16; i++ {
		b := make([]byte, fuzzHeader+8*3+unvSlotBytes*(1+rng.Intn(40)))
		rng.Read(b)
		b[3] = 3
		out = append(out, b)
	}
	return out
}

func FuzzUnverified(f *testing.F) {
	for _, s := range unvSeeds(f) {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in []byte) { unvOne(t, in) })
}

// TestUnverifiedRandomInputs covers the fuzz body in go test: mutated seeds
// and noise.
func TestUnverifiedRandomInputs(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	seeds := unvSeeds(t)
	if len(seeds) == 0 {
		t.Fatal("no seeds")
	}
	for i := 0; i < 8000; i++ {
		var in []byte
		if i%4 == 0 {
			in = make([]byte, fuzzHeader+8*4+unvSlotBytes*(1+rng.Intn(60)))
			rng.Read(in)
		} else {
			in = append([]byte(nil), seeds[rng.Intn(len(seeds))]...)
			for k := rng.Intn(5); k >= 0; k-- {
				in[rng.Intn(len(in))] = byte(rng.Intn(256))
			}
		}
		unvOne(t, in)
	}
}

func unsafeBytes(w []uint64) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(&w[0])), len(w)*8)
}
