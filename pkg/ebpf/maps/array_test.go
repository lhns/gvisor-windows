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
	"sync"
	"sync/atomic"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// Ported from tools/testing/selftests/bpf/test_maps.c (Linux a79543c1),
// test_arraymap.
func TestArraySelftest(t *testing.T) {
	m := newMap(t, spec(linux.BPF_MAP_TYPE_ARRAY, 4, 8, 2, 0), newFakeEnv())
	defer m.Release()
	v := make([]byte, 8)
	next := make([]byte, 4)

	wantErr(t, "insert 1", nil, m.Update(le32(1), le64(1234), linux.BPF_ANY))
	wantErr(t, "NOEXIST 1", linuxerr.EEXIST, m.Update(le32(1), le64(0), linux.BPF_NOEXIST))
	wantErr(t, "lookup 1", nil, m.Lookup(le32(1), v, 0))
	if get64(v) != 1234 {
		t.Errorf("value = %d", get64(v))
	}
	wantErr(t, "lookup 0", nil, m.Lookup(le32(0), v, 0))
	if get64(v) != 0 {
		t.Errorf("fresh element = %d, want zero", get64(v))
	}
	wantErr(t, "EXIST 2 (out of range)", linuxerr.E2BIG, m.Update(le32(2), le64(0), linux.BPF_EXIST))
	wantErr(t, "lookup 2", linuxerr.ENOENT, m.Lookup(le32(2), v, 0))

	wantErr(t, "first key", nil, m.NextKey(nil, next))
	if get32(next) != 0 {
		t.Errorf("first key = %d", get32(next))
	}
	wantErr(t, "next of out-of-range key", nil, m.NextKey(le32(2), next))
	if get32(next) != 0 {
		t.Errorf("next of key 2 = %d, want 0", get32(next))
	}
	wantErr(t, "next of 0", nil, m.NextKey(le32(0), next))
	if get32(next) != 1 {
		t.Errorf("next of 0 = %d, want 1", get32(next))
	}
	wantErr(t, "next of the last", linuxerr.ENOENT, m.NextKey(le32(1), next))
	wantErr(t, "delete", linuxerr.EINVAL, m.Delete(le32(1)))
}

func TestArrayUpdateOrder(t *testing.T) {
	m := newMap(t, spec(linux.BPF_MAP_TYPE_ARRAY, 4, 8, 4, 0), newFakeEnv())
	defer m.Release()
	// Flags are checked first, then the index, then NOEXIST.
	wantErr(t, "bad flags beat the index", linuxerr.EINVAL, m.Update(le32(99), le64(1), 3))
	wantErr(t, "index beats NOEXIST", linuxerr.E2BIG, m.Update(le32(99), le64(1), linux.BPF_NOEXIST))
	wantErr(t, "NOEXIST in range", linuxerr.EEXIST, m.Update(le32(3), le64(1), linux.BPF_NOEXIST))
	wantErr(t, "EXIST in range", nil, m.Update(le32(3), le64(1), linux.BPF_EXIST))
	wantErr(t, "ANY in range", nil, m.Update(le32(0), le64(2), linux.BPF_ANY))
	wantErr(t, "index 4", linuxerr.E2BIG, m.Update(le32(4), le64(1), linux.BPF_ANY))
	wantErr(t, "index 0xFFFFFFFF", linuxerr.E2BIG, m.Update(le32(0xFFFFFFFF), le64(1), linux.BPF_ANY))
	for _, flags := range []uint64{4, 8, 16, 1 << 32, ^uint64(0)} {
		wantErr(t, "unknown flags", linuxerr.EINVAL, m.Update(le32(0), le64(1), flags))
	}
	v := make([]byte, 8)
	wantErr(t, "lookup flags", linuxerr.EINVAL, m.Lookup(le32(0), v, linux.BPF_F_LOCK))
	wantErr(t, "lookup", linuxerr.ENOENT, m.Lookup(le32(4), v, 0))
	// Delete is EINVAL for every key, in range or not.
	for _, k := range []uint32{0, 3, 4, 0xFFFFFFFF} {
		wantErr(t, "delete", linuxerr.EINVAL, m.Delete(le32(k)))
	}
}

func TestArrayIteration(t *testing.T) {
	const n = 50
	m := newMap(t, spec(linux.BPF_MAP_TYPE_ARRAY, 4, 4, n, 0), newFakeEnv())
	defer m.Release()
	keys := walk(t, m, n+1)
	if len(keys) != n {
		t.Fatalf("walk visits %d keys, want %d", len(keys), n)
	}
	for i, k := range keys {
		if get32(k) != uint32(i) {
			t.Fatalf("key %d is %d", i, get32(k))
		}
	}
	next := make([]byte, 4)
	for _, k := range []uint32{n, n + 5, 0xFFFFFFFF} {
		wantErr(t, "next of an out-of-range key", nil, m.NextKey(le32(k), next))
		if get32(next) != 0 {
			t.Errorf("next of %d = %d, want 0", k, get32(next))
		}
	}
}

func TestArrayValueSizes(t *testing.T) {
	// A value size that is not a multiple of 8: only ValueSize bytes move,
	// elements do not bleed into each other.
	for _, vs := range []uint32{1, 3, 5, 7, 8, 9, 15, 16, 100} {
		m := newMap(t, spec(linux.BPF_MAP_TYPE_ARRAY, 4, vs, 5, 0), newFakeEnv())
		pm := progMap(t, m)
		for i := uint32(0); i < 5; i++ {
			val := make([]byte, vs)
			for j := range val {
				val[j] = byte(i + 1)
			}
			wantErr(t, "update", nil, m.Update(le32(i), val, linux.BPF_ANY))
		}
		for i := uint32(0); i < 5; i++ {
			out := make([]byte, vs)
			wantErr(t, "lookup", nil, m.Lookup(le32(i), out, 0))
			for _, c := range out {
				if c != byte(i+1) {
					t.Fatalf("value size %d element %d = %x", vs, i, out)
				}
			}
			p := pm.LookupProg(le32(i), 0)
			if uint32(len(p)) != vs || !eq(p, out) {
				t.Errorf("value size %d element %d: LookupProg = %x, want %x", vs, i, p, out)
			}
			if !aligned8(p) {
				t.Errorf("value size %d element %d is not 8-byte aligned", vs, i)
			}
		}
		m.Release()
	}
}

func TestArrayProg(t *testing.T) {
	m := newMap(t, spec(linux.BPF_MAP_TYPE_ARRAY, 4, 8, 4, 0), newFakeEnv())
	defer m.Release()
	pm := progMap(t, m)
	if pm.LookupProg(le32(4), 0) != nil || pm.LookupProg(le32(0xFFFFFFFF), 0) != nil {
		t.Error("LookupProg out of range is not nil")
	}
	v := pm.LookupProg(le32(2), 0)
	copy(v, le64(55))
	out := make([]byte, 8)
	wantErr(t, "lookup", nil, m.Lookup(le32(2), out, 0))
	if get64(out) != 55 {
		t.Errorf("program write not visible: %d", get64(out))
	}
	wantErr(t, "UpdateProg", nil, pm.UpdateProg(le32(2), le64(66), linux.BPF_EXIST, 0))
	if get64(v) != 66 {
		t.Errorf("held slice after UpdateProg = %d (in place)", get64(v))
	}
	wantErr(t, "UpdateProg NOEXIST", linuxerr.EEXIST, pm.UpdateProg(le32(2), le64(1), linux.BPF_NOEXIST, 0))
	wantErr(t, "UpdateProg range", linuxerr.E2BIG, pm.UpdateProg(le32(9), le64(1), linux.BPF_ANY, 0))
	wantErr(t, "DeleteProg", linuxerr.EINVAL, pm.DeleteProg(le32(2)))
	key := le32(1)
	if n := testing.AllocsPerRun(200, func() { _ = pm.LookupProg(key, 0) }); n != 0 {
		t.Errorf("LookupProg allocates %v times per run", n)
	}
}

func TestArrayMmapableFlag(t *testing.T) {
	m := newMap(t, spec(linux.BPF_MAP_TYPE_ARRAY, 4, 8, 3, linux.BPF_F_MMAPABLE), newFakeEnv())
	defer m.Release()
	if m.Flags() != linux.BPF_F_MMAPABLE {
		t.Errorf("Flags = %#x", m.Flags())
	}
	wantErr(t, "update", nil, m.Update(le32(1), le64(5), 0))
}

func TestArrayConcurrentAtomicAdd(t *testing.T) {
	const workers, iters = 8, 20000
	m := newMap(t, spec(linux.BPF_MAP_TYPE_ARRAY, 4, 8, 2, 0), newFakeEnv())
	defer m.Release()
	pm := progMap(t, m)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			key := le32(1)
			for i := 0; i < iters; i++ {
				atomic.AddUint64(wordPtr(pm.LookupProg(key, 0)), 1)
			}
		}()
	}
	wg.Wait()
	out := make([]byte, 8)
	wantErr(t, "lookup", nil, m.Lookup(le32(1), out, 0))
	if get64(out) != workers*iters {
		t.Errorf("sum = %d, want %d", get64(out), workers*iters)
	}
}

// Per-CPU arrays.

func pcpuArray(t *testing.T, value, max uint32) (maps.Map, maps.ProgMap) {
	m := newMap(t, spec(linux.BPF_MAP_TYPE_PERCPU_ARRAY, 4, value, max, 0), newFakeEnv())
	return m, progMap(t, m)
}

// Ported from test_maps.c test_arraymap_percpu.
func TestPercpuArraySelftest(t *testing.T) {
	m, _ := pcpuArray(t, 8, 2)
	defer m.Release()
	vals := slots(100, 101, 102, 103)
	buf := make([]byte, testNCPU*8)
	next := make([]byte, 4)

	wantErr(t, "insert 1", nil, m.Update(le32(1), vals, linux.BPF_ANY))
	wantErr(t, "NOEXIST", linuxerr.EEXIST, m.Update(le32(1), slots(0, 1, 2, 3), linux.BPF_NOEXIST))
	wantErr(t, "lookup 1", nil, m.Lookup(le32(1), buf, 0))
	if !eq(buf, vals) {
		t.Errorf("lookup = %x, want %x", buf, vals)
	}
	wantErr(t, "lookup 0", nil, m.Lookup(le32(0), buf, 0))
	if !eq(buf, slots(0, 0, 0, 0)) {
		t.Errorf("fresh element = %x, want zeros", buf)
	}
	wantErr(t, "EXIST 2", linuxerr.E2BIG, m.Update(le32(2), vals, linux.BPF_EXIST))
	wantErr(t, "lookup 2", linuxerr.ENOENT, m.Lookup(le32(2), buf, 0))
	wantErr(t, "first", nil, m.NextKey(nil, next))
	if get32(next) != 0 {
		t.Errorf("first key = %d", get32(next))
	}
	wantErr(t, "after 0", nil, m.NextKey(le32(0), next))
	if get32(next) != 1 {
		t.Errorf("next of 0 = %d", get32(next))
	}
	wantErr(t, "after the last", linuxerr.ENOENT, m.NextKey(le32(1), next))
	wantErr(t, "delete", linuxerr.EINVAL, m.Delete(le32(1)))
}

// Ported from test_maps.c test_arraymap_percpu_many_keys.
func TestPercpuArrayManyKeys(t *testing.T) {
	const n = 2000
	m, _ := pcpuArray(t, 8, n)
	defer m.Release()
	vals := slots(10, 11, 12, 13)
	for k := uint32(0); k < n; k++ {
		wantErr(t, "update", nil, m.Update(le32(k), vals, linux.BPF_ANY))
	}
	buf := make([]byte, testNCPU*8)
	for k := uint32(0); k < n; k++ {
		wantErr(t, "lookup", nil, m.Lookup(le32(k), buf, 0))
		if !eq(buf, vals) {
			t.Fatalf("key %d = %x", k, buf)
		}
	}
}

func TestPercpuArrayLayoutAndProg(t *testing.T) {
	m, pm := pcpuArray(t, 5, 3) // slots are 8 bytes wide, values 5
	defer m.Release()
	if m.ValueSizeUser() != testNCPU*8 {
		t.Fatalf("ValueSizeUser = %d", m.ValueSizeUser())
	}
	// A program writes only its CPU's slot.
	for cpu := 0; cpu < testNCPU; cpu++ {
		v := pm.LookupProg(le32(1), cpu)
		if len(v) != 5 || !aligned8(v) {
			t.Fatalf("cpu %d slot: len %d, aligned %v", cpu, len(v), aligned8(v))
		}
		copy(v, []byte{byte(cpu + 1), 0, 0, 0, 9})
	}
	out := make([]byte, testNCPU*8)
	wantErr(t, "lookup", nil, m.Lookup(le32(1), out, 0))
	for cpu := 0; cpu < testNCPU; cpu++ {
		slot := out[cpu*8 : cpu*8+8]
		if slot[0] != byte(cpu+1) || slot[4] != 9 || slot[5] != 0 || slot[6] != 0 || slot[7] != 0 {
			t.Errorf("cpu %d slot = %x", cpu, slot)
		}
	}
	wantErr(t, "UpdateProg cpu 2", nil, pm.UpdateProg(le32(1), []byte{0xEE, 0, 0, 0, 0xDD}, linux.BPF_EXIST, 2))
	wantErr(t, "lookup", nil, m.Lookup(le32(1), out, 0))
	if out[0] != 1 || out[8] != 2 || out[16] != 0xEE || out[20] != 0xDD || out[24] != 4 {
		t.Errorf("after UpdateProg: %x", out)
	}
	wantErr(t, "UpdateProg NOEXIST", linuxerr.EEXIST, pm.UpdateProg(le32(1), make([]byte, 5), linux.BPF_NOEXIST, 0))
	wantErr(t, "UpdateProg range", linuxerr.E2BIG, pm.UpdateProg(le32(3), make([]byte, 5), linux.BPF_ANY, 0))
	wantErr(t, "DeleteProg", linuxerr.EINVAL, pm.DeleteProg(le32(1)))
	if pm.LookupProg(le32(3), 0) != nil {
		t.Error("LookupProg out of range is not nil")
	}
	if pm.LookupProg(le32(1), testNCPU) != nil || pm.LookupProg(le32(1), -1) != nil {
		t.Error("LookupProg for a CPU out of range is not nil")
	}
	// A user update writes every slot, only ValueSize bytes of each.
	user := make([]byte, testNCPU*8)
	for i := range user {
		user[i] = 0x11
	}
	wantErr(t, "user update", nil, m.Update(le32(1), user, linux.BPF_ANY))
	wantErr(t, "lookup", nil, m.Lookup(le32(1), out, 0))
	for cpu := 0; cpu < testNCPU; cpu++ {
		if !eq(out[cpu*8:cpu*8+5], user[:5]) || !eq(out[cpu*8+5:cpu*8+8], []byte{0, 0, 0}) {
			t.Errorf("cpu %d slot after user update = %x", cpu, out[cpu*8:cpu*8+8])
		}
	}
	wantErr(t, "BPF_F_ALL_CPUS", linuxerr.EINVAL, m.Update(le32(1), user, linux.BPF_F_ALL_CPUS))
}

func TestPercpuArrayConcurrentAtomicAdd(t *testing.T) {
	const iters = 20000
	m, pm := pcpuArray(t, 8, 2)
	defer m.Release()
	var wg sync.WaitGroup
	for cpu := 0; cpu < testNCPU; cpu++ {
		for w := 0; w < 2; w++ {
			wg.Add(1)
			go func(cpu int) {
				defer wg.Done()
				key := le32(0)
				for i := 0; i < iters; i++ {
					atomic.AddUint64(wordPtr(pm.LookupProg(key, cpu)), 1)
				}
			}(cpu)
		}
	}
	wg.Wait()
	out := make([]byte, testNCPU*8)
	wantErr(t, "lookup", nil, m.Lookup(le32(0), out, 0))
	if want := slots(2*iters, 2*iters, 2*iters, 2*iters); !eq(out, want) {
		t.Errorf("sums = %x, want %x", out, want)
	}
}
