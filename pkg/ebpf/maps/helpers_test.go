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

package maps_test

import (
	"bytes"
	"encoding/binary"
	"sync"
	"testing"
	"unsafe"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
	"gvisor.dev/gvisor/pkg/errors"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/safemem"
)

// testNCPU is the possible-CPU count of the test sandbox.
const testNCPU = 4

// memCap is the cap of the fake eBPF memory accounting (the Sentry's is 64
// MiB).
const memCap = 64 << 20

func le32(v uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return b
}

func le64(v uint64) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, v)
	return b
}

func get32(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }
func get64(b []byte) uint64 { return binary.LittleEndian.Uint64(b) }

// wantErr checks err against the expected errno; want == nil means success.
func wantErr(t *testing.T, what string, want *errors.Error, err error) {
	t.Helper()
	if want == nil {
		if err != nil {
			t.Errorf("%s: got %v, want success", what, err)
		}
		return
	}
	if err == nil {
		t.Errorf("%s: succeeded, want %v", what, want)
		return
	}
	if !linuxerr.Equals(want, err) {
		t.Errorf("%s: got %v, want %v", what, err, want)
	}
}

// fakeEnv is the Sentry side of maps.Env: it accounts memory, hands out ring
// buffer memory and knows a set of network devices.
type fakeEnv struct {
	mu        sync.Mutex
	limit     uint64
	used      uint64
	events    []string
	charges   []uint64
	uncharges []uint64
	allocFail error
	netdevs   map[int32]bool
	rings     []*ringMem
	layout    []int // data block sizes of the next ring; nil: one block
}

func newFakeEnv() *fakeEnv {
	return &fakeEnv{limit: memCap, netdevs: map[int32]bool{1: true, 2: true, 3: true}}
}

func (f *fakeEnv) env() maps.Env {
	return maps.Env{
		NCPU: testNCPU,
		Charge: func(n uint64) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.events = append(f.events, "charge")
			if f.used+n > f.limit {
				return linuxerr.ENOMEM
			}
			f.used += n
			f.charges = append(f.charges, n)
			return nil
		},
		Uncharge: func(n uint64) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.events = append(f.events, "uncharge")
			f.used -= n
			f.uncharges = append(f.uncharges, n)
		},
		AllocRingbuf: func(dataSize uint64) (maps.RingbufMemory, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.events = append(f.events, "alloc")
			if f.allocFail != nil {
				return maps.RingbufMemory{}, f.allocFail
			}
			rm := newRingMem(dataSize, f.layout)
			f.rings = append(f.rings, rm)
			return rm.memory(), nil
		},
		NetDevExists: func(ifindex int32) bool { return f.netdevs[ifindex] },
	}
}

func (f *fakeEnv) eventLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.events...)
}

// checkAccounting checks that the map was charged exactly its MemoryUsage and
// that Release returned exactly that, once.
func (f *fakeEnv) checkAccounting(t *testing.T, m maps.Map) {
	t.Helper()
	f.mu.Lock()
	charges := append([]uint64(nil), f.charges...)
	f.mu.Unlock()
	if len(charges) != 1 || charges[0] != m.MemoryUsage() || charges[0] == 0 {
		t.Fatalf("charges = %v, MemoryUsage = %d: want one charge equal to MemoryUsage", charges, m.MemoryUsage())
	}
	m.Release()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.uncharges) != 1 || f.uncharges[0] != charges[0] || f.used != 0 {
		t.Errorf("after Release: uncharges = %v, used = %d, want one uncharge of %d and 0 used", f.uncharges, f.used, charges[0])
	}
}

func alignedBytes(n int) []byte {
	w := make([]uint64, (n+7)/8)
	if len(w) == 0 {
		return nil
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(&w[0])), n)
}

const guardSize = 64

// guarded returns an 8-byte-aligned n-byte slice with guard bytes before and
// after it, filled with 0xAA.
func guarded(n int) (mem, before, after []byte) {
	all := alignedBytes(n + 2*guardSize)
	for i := range all {
		all[i] = 0xAA
	}
	for i := guardSize; i < guardSize+n; i++ {
		all[i] = 0
	}
	return all[guardSize : guardSize+n : guardSize+n], all[:guardSize], all[guardSize+n:]
}

// ringMem is ring buffer memory as the Sentry would provide it.
type ringMem struct {
	cons, prod []byte
	blocks     [][]byte
	guards     [][]byte
	released   int
	size       uint64
}

func newRingMem(dataSize uint64, layout []int) *ringMem {
	if layout == nil {
		layout = []int{int(dataSize)}
	}
	rm := &ringMem{size: dataSize}
	var b, a []byte
	rm.cons, b, a = guarded(4096)
	rm.guards = append(rm.guards, b, a)
	rm.prod, b, a = guarded(4096)
	rm.guards = append(rm.guards, b, a)
	total := 0
	for _, n := range layout {
		var blk []byte
		blk, b, a = guarded(n)
		rm.blocks = append(rm.blocks, blk)
		rm.guards = append(rm.guards, b, a)
		total += n
	}
	if uint64(total) != dataSize {
		panic("layout does not add up to the data size")
	}
	return rm
}

func (rm *ringMem) memory() maps.RingbufMemory {
	var blks []safemem.Block
	for _, b := range rm.blocks {
		blks = append(blks, safemem.BlockFromSafeSlice(b))
	}
	return maps.RingbufMemory{
		Consumer: safemem.BlockFromSafeSlice(rm.cons),
		Producer: safemem.BlockFromSafeSlice(rm.prod),
		Data:     safemem.BlockSeqFromSlice(blks),
		Release:  func() { rm.released++ },
	}
}

func (rm *ringMem) checkGuards(t *testing.T) {
	t.Helper()
	for i, g := range rm.guards {
		for j, v := range g {
			if v != 0xAA {
				t.Fatalf("guard %d byte %d overwritten (%#x)", i, j, v)
			}
		}
	}
}

// dataAt reads n bytes of the data area at off, across blocks.
func (rm *ringMem) dataAt(off uint64, n int) []byte {
	out := make([]byte, 0, n)
	for _, b := range rm.blocks {
		l := uint64(len(b))
		if off >= l {
			off -= l
			continue
		}
		take := min(uint64(n-len(out)), l-off)
		out = append(out, b[off:off+take]...)
		off = 0
		if len(out) == n {
			break
		}
	}
	if len(out) != n {
		panic("dataAt out of range")
	}
	return out
}

func (rm *ringMem) setData(off uint64, p []byte) {
	for len(p) > 0 {
		for _, b := range rm.blocks {
			l := uint64(len(b))
			if off >= l {
				off -= l
				continue
			}
			n := copy(b[off:], p)
			p = p[n:]
			off = 0
		}
	}
}

func (rm *ringMem) hdrLen(off uint64) uint32 { return get32(rm.dataAt(off, 4)) }
func (rm *ringMem) hdrPgOff(off uint64) uint32 {
	return get32(rm.dataAt(off+4, 4))
}
func (rm *ringMem) producerPos() uint64  { return get64(rm.prod) }
func (rm *ringMem) setConsumer(v uint64) { binary.LittleEndian.PutUint64(rm.cons, v) }

// newMap creates a map or fails the test.
func newMap(t *testing.T, spec maps.Spec, f *fakeEnv) maps.Map {
	t.Helper()
	m, err := maps.New(spec, f.env())
	if err != nil {
		t.Fatalf("New(%+v): %v", spec, err)
	}
	return m
}

func progMap(t *testing.T, m maps.Map) maps.ProgMap {
	t.Helper()
	pm, ok := m.(maps.ProgMap)
	if !ok {
		t.Fatalf("%T is not a ProgMap", m)
	}
	return pm
}

// words reads a map-value slice as uint64 words, for the atomic tests.
func wordPtr(b []byte) *uint64 {
	if uintptr(unsafe.Pointer(&b[0]))%8 != 0 {
		panic("value memory is not 8-byte aligned")
	}
	return (*uint64)(unsafe.Pointer(&b[0]))
}

func aligned8(b []byte) bool { return uintptr(unsafe.Pointer(&b[0]))%8 == 0 }

func eq(a, b []byte) bool { return bytes.Equal(a, b) }

var (
	_ = linux.BPF_ANY
)
