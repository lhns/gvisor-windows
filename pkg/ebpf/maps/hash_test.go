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
	"gvisor.dev/gvisor/pkg/errors"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

func hashSpec(key, value, max uint32) maps.Spec {
	return spec(linux.BPF_MAP_TYPE_HASH, key, value, max, 0)
}

// walk returns every key NextKey visits from the start, and fails on a loop.
func walk(t *testing.T, m maps.Map, limit int) [][]byte {
	t.Helper()
	var keys [][]byte
	var cur []byte
	for {
		next := make([]byte, m.Spec().KeySize)
		err := m.NextKey(cur, next)
		if linuxerr.Equals(linuxerr.ENOENT, err) {
			return keys
		}
		if err != nil {
			t.Fatalf("NextKey(%x): %v", cur, err)
		}
		keys = append(keys, next)
		cur = next
		if len(keys) > limit {
			t.Fatalf("walk does not end after %d keys", limit)
		}
	}
}

// Ported from tools/testing/selftests/bpf/test_maps.c (Linux a79543c1),
// test_hashmap, with 8-byte keys and values and max_entries 2.
func TestHashSelftest(t *testing.T) {
	m := newMap(t, hashSpec(8, 8, 2), newFakeEnv())
	defer m.Release()
	val := make([]byte, 8)

	wantErr(t, "insert 1", nil, m.Update(le64(1), le64(1234), linux.BPF_ANY))
	wantErr(t, "NOEXIST on 1", linuxerr.EEXIST, m.Update(le64(1), le64(0), linux.BPF_NOEXIST))
	wantErr(t, "flags -1", linuxerr.EINVAL, m.Update(le64(1), le64(0), ^uint64(0)))
	wantErr(t, "lookup 1", nil, m.Lookup(le64(1), val, 0))
	if get64(val) != 1234 {
		t.Errorf("value = %d, want 1234", get64(val))
	}
	wantErr(t, "insert 2", nil, m.Update(le64(2), le64(1234), linux.BPF_ANY))
	wantErr(t, "lookup 2", nil, m.Lookup(le64(2), val, 0))
	wantErr(t, "delete 2", nil, m.Delete(le64(2)))
	wantErr(t, "lookup deleted 2", linuxerr.ENOENT, m.Lookup(le64(2), val, 0))
	wantErr(t, "EXIST on missing 2", linuxerr.ENOENT, m.Update(le64(2), le64(1234), linux.BPF_EXIST))
	wantErr(t, "NOEXIST 2", nil, m.Update(le64(2), le64(1234), linux.BPF_NOEXIST))
	wantErr(t, "full: insert 0", linuxerr.E2BIG, m.Update(le64(0), le64(1234), linux.BPF_NOEXIST))
	wantErr(t, "full: EXIST 1", nil, m.Update(le64(1), le64(1234), linux.BPF_EXIST))
	wantErr(t, "full: ANY 2", nil, m.Update(le64(2), le64(1234), linux.BPF_ANY))
	wantErr(t, "full: insert 3", linuxerr.E2BIG, m.Update(le64(3), le64(1234), linux.BPF_NOEXIST))
	wantErr(t, "delete missing 0", linuxerr.ENOENT, m.Delete(le64(0)))

	first := make([]byte, 8)
	next := make([]byte, 8)
	wantErr(t, "first key", nil, m.NextKey(nil, first))
	if k := get64(first); k != 1 && k != 2 {
		t.Fatalf("first key = %d", k)
	}
	// An absent key (0) gives the first key again.
	wantErr(t, "next of absent key", nil, m.NextKey(le64(0), next))
	if !eq(next, first) {
		t.Errorf("next of absent key = %x, want the first key %x", next, first)
	}
	wantErr(t, "second key", nil, m.NextKey(first, next))
	if k := get64(next); (k != 1 && k != 2) || eq(next, first) {
		t.Errorf("second key = %d (first %d)", k, get64(first))
	}
	wantErr(t, "after the last", linuxerr.ENOENT, m.NextKey(next, make([]byte, 8)))

	wantErr(t, "delete 1", nil, m.Delete(le64(1)))
	wantErr(t, "delete 2", nil, m.Delete(le64(2)))
	wantErr(t, "delete 2 again", linuxerr.ENOENT, m.Delete(le64(2)))
	wantErr(t, "empty: first", linuxerr.ENOENT, m.NextKey(nil, next))
	wantErr(t, "empty: after 0", linuxerr.ENOENT, m.NextKey(le64(0), next))
}

func TestHashUpdateFlags(t *testing.T) {
	m := newMap(t, hashSpec(4, 8, 8), newFakeEnv())
	defer m.Release()
	k := le32(7)
	for _, flags := range []uint64{3, 4, 5, 7, 8, 16, 24, 1 << 32, 1<<32 | 1, ^uint64(0), linux.BPF_F_LOCK | linux.BPF_NOEXIST} {
		wantErr(t, "bad flags", linuxerr.EINVAL, m.Update(k, le64(1), flags))
	}
	if keys := walk(t, m, 10); len(keys) != 0 {
		t.Fatalf("a rejected update inserted %v", keys)
	}
	wantErr(t, "EXIST on an empty map", linuxerr.ENOENT, m.Update(k, le64(1), linux.BPF_EXIST))
	wantErr(t, "NOEXIST", nil, m.Update(k, le64(1), linux.BPF_NOEXIST))
	wantErr(t, "NOEXIST again", linuxerr.EEXIST, m.Update(k, le64(2), linux.BPF_NOEXIST))
	wantErr(t, "EXIST", nil, m.Update(k, le64(3), linux.BPF_EXIST))
	wantErr(t, "ANY", nil, m.Update(k, le64(4), linux.BPF_ANY))
	v := make([]byte, 8)
	wantErr(t, "lookup", nil, m.Lookup(k, v, 0))
	if get64(v) != 4 {
		t.Errorf("value = %d, want 4", get64(v))
	}
	// Lookup flags: BPF_F_LOCK needs a spin lock in the value, which there
	// never is; anything else is unknown.
	for _, flags := range []uint64{linux.BPF_F_LOCK, 1, 2, 8, 1 << 32} {
		wantErr(t, "lookup flags", linuxerr.EINVAL, m.Lookup(k, v, flags))
	}
}

func TestHashFull(t *testing.T) {
	m := newMap(t, hashSpec(4, 4, 4), newFakeEnv())
	defer m.Release()
	for i := uint32(0); i < 4; i++ {
		wantErr(t, "insert", nil, m.Update(le32(i), le32(i), linux.BPF_NOEXIST))
	}
	wantErr(t, "5th key", linuxerr.E2BIG, m.Update(le32(100), le32(1), linux.BPF_ANY))
	wantErr(t, "5th key NOEXIST", linuxerr.E2BIG, m.Update(le32(100), le32(1), linux.BPF_NOEXIST))
	// The flag check comes before the full check.
	wantErr(t, "5th key EXIST", linuxerr.ENOENT, m.Update(le32(100), le32(1), linux.BPF_EXIST))
	wantErr(t, "existing key NOEXIST", linuxerr.EEXIST, m.Update(le32(2), le32(1), linux.BPF_NOEXIST))
	wantErr(t, "overwrite while full", nil, m.Update(le32(2), le32(99), linux.BPF_ANY))
	v := make([]byte, 4)
	wantErr(t, "lookup", nil, m.Lookup(le32(2), v, 0))
	if get32(v) != 99 {
		t.Errorf("value = %d", get32(v))
	}
	wantErr(t, "delete", nil, m.Delete(le32(1)))
	wantErr(t, "insert after delete", nil, m.Update(le32(100), le32(1), linux.BPF_NOEXIST))
	wantErr(t, "full again", linuxerr.E2BIG, m.Update(le32(101), le32(1), linux.BPF_ANY))
	// Repeated insert/delete churn never leaks capacity.
	for i := uint32(0); i < 1000; i++ {
		wantErr(t, "churn delete", nil, m.Delete(le32(100)))
		wantErr(t, "churn insert", nil, m.Update(le32(100), le32(i), linux.BPF_NOEXIST))
	}
	wantErr(t, "full after churn", linuxerr.E2BIG, m.Update(le32(102), le32(1), linux.BPF_ANY))
}

func TestHashKeySizes(t *testing.T) {
	// Odd sizes, and sizes that are not a multiple of 4 or 8.
	for _, ks := range []uint32{1, 2, 3, 4, 5, 7, 8, 9, 12, 16, 17, 33, 100} {
		m := newMap(t, hashSpec(ks, 4, 64), newFakeEnv())
		var keys [][]byte
		for i := 0; i < 50; i++ {
			k := make([]byte, ks)
			for j := range k {
				k[j] = byte(i*7 + j)
			}
			k[ks-1] = byte(i) // distinct even for ks == 1
			keys = append(keys, k)
			wantErr(t, "insert", nil, m.Update(k, le32(uint32(i)), linux.BPF_NOEXIST))
		}
		for i, k := range keys {
			v := make([]byte, 4)
			wantErr(t, "lookup", nil, m.Lookup(k, v, 0))
			if get32(v) != uint32(i) {
				t.Errorf("key size %d: value %d, want %d", ks, get32(v), i)
			}
		}
		if got := walk(t, m, 100); len(got) != len(keys) {
			t.Errorf("key size %d: walk visits %d keys, want %d", ks, len(got), len(keys))
		}
		m.Release()
	}
}

// Ported from test_maps.c test_map_large: a 4 KiB key.
func TestHashBigKey(t *testing.T) {
	const ks = 4112
	m := newMap(t, hashSpec(ks, 4, 100), newFakeEnv())
	defer m.Release()
	mk := func(i int) []byte {
		k := make([]byte, ks)
		k[ks-8] = byte(i)
		k[0] = 1
		return k
	}
	for i := 0; i < 100; i++ {
		wantErr(t, "insert", nil, m.Update(mk(i), le32(uint32(i)), linux.BPF_NOEXIST))
	}
	wantErr(t, "101st", linuxerr.E2BIG, m.Update(mk(200), le32(1), linux.BPF_NOEXIST))
	if got := walk(t, m, 200); len(got) != 100 {
		t.Errorf("walk visits %d keys, want 100", len(got))
	}
	v := make([]byte, 4)
	wantErr(t, "lookup", nil, m.Lookup(mk(0), v, 0))
	k := mk(0)
	k[0] = 2
	wantErr(t, "lookup differing key", linuxerr.ENOENT, m.Lookup(k, v, 0))
}

// Every key is visited exactly once, also while previously visited keys are
// deleted (the idiom Linux supports: fetch the next key, then delete the
// current one).
func TestHashIteration(t *testing.T) {
	const n = 1000
	m := newMap(t, hashSpec(4, 4, 2048), newFakeEnv())
	defer m.Release()
	for i := uint32(0); i < n; i++ {
		wantErr(t, "insert", nil, m.Update(le32(i), le32(i), linux.BPF_NOEXIST))
	}
	seen := map[uint32]int{}
	for _, k := range walk(t, m, n+5) {
		seen[get32(k)]++
	}
	if len(seen) != n {
		t.Fatalf("walk visited %d distinct keys, want %d", len(seen), n)
	}
	for k, c := range seen {
		if c != 1 || k >= n {
			t.Fatalf("key %d visited %d times", k, c)
		}
	}

	// Walk and delete the previous key after fetching the next.
	seen = map[uint32]int{}
	var cur []byte
	for {
		next := make([]byte, 4)
		err := m.NextKey(cur, next)
		if cur != nil {
			wantErr(t, "delete visited", nil, m.Delete(cur))
		}
		if linuxerr.Equals(linuxerr.ENOENT, err) {
			break
		}
		wantErr(t, "NextKey", nil, err)
		seen[get32(next)]++
		cur = next
	}
	if len(seen) != n {
		t.Fatalf("walk with deletes visited %d keys, want %d", len(seen), n)
	}
	for k, c := range seen {
		if c != 1 {
			t.Fatalf("key %d visited %d times", k, c)
		}
	}
	if keys := walk(t, m, 10); len(keys) != 0 {
		t.Errorf("%d keys left after deleting every visited key", len(keys))
	}

	// Deleting the cursor itself: NextKey of a key that is gone starts over
	// at the first key, so draining by "delete the key just returned" still
	// ends.
	for i := uint32(0); i < n; i++ {
		wantErr(t, "refill", nil, m.Update(le32(i), le32(i), linux.BPF_NOEXIST))
	}
	cur = nil
	deleted := 0
	for {
		next := make([]byte, 4)
		if err := m.NextKey(cur, next); err != nil {
			wantErr(t, "end of drain", linuxerr.ENOENT, err)
			break
		}
		wantErr(t, "delete cursor", nil, m.Delete(next))
		deleted++
		cur = next
		if deleted > n {
			t.Fatal("drain does not end")
		}
	}
	if deleted != n {
		t.Errorf("drained %d keys, want %d", deleted, n)
	}
}

// Ported from test_maps.c test_hashmap_walk: update every element in place
// while walking, then check the values.
func TestHashWalkAndUpdate(t *testing.T) {
	const n = 10000
	m := newMap(t, hashSpec(8, 24, n), newFakeEnv())
	defer m.Release()
	val := make([]byte, 24)
	for i := uint64(0); i < n; i++ {
		copy(val, le64(i))
		wantErr(t, "fill", nil, m.Update(le64(i), val, linux.BPF_NOEXIST))
	}
	keys := walk(t, m, n+1)
	if len(keys) != n {
		t.Fatalf("walk visits %d keys, want %d", len(keys), n)
	}
	for _, k := range keys {
		wantErr(t, "lookup", nil, m.Lookup(k, val, 0))
		copy(val, le64(get64(val)+1))
		wantErr(t, "update in the walk", nil, m.Update(k, val, linux.BPF_EXIST))
	}
	keys = walk(t, m, n+1)
	if len(keys) != n {
		t.Fatalf("second walk visits %d keys, want %d", len(keys), n)
	}
	for _, k := range keys {
		wantErr(t, "lookup", nil, m.Lookup(k, val, 0))
		if get64(val)-1 != get64(k) {
			t.Fatalf("key %d has value %d", get64(k), get64(val))
		}
	}
}

func TestHashZeroSeedDeterministicOrder(t *testing.T) {
	order := func() []uint32 {
		m := newMap(t, spec(linux.BPF_MAP_TYPE_HASH, 4, 4, 64, linux.BPF_F_ZERO_SEED), newFakeEnv())
		defer m.Release()
		for i := uint32(0); i < 40; i++ {
			wantErr(t, "insert", nil, m.Update(le32(i*977), le32(i), linux.BPF_ANY))
		}
		var out []uint32
		for _, k := range walk(t, m, 100) {
			out = append(out, get32(k))
		}
		return out
	}
	a, b := order(), order()
	if len(a) != 40 || len(a) != len(b) {
		t.Fatalf("walks visit %d and %d keys", len(a), len(b))
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("ZERO_SEED walks differ at %d: %d vs %d", i, a[i], b[i])
		}
	}
}

func TestHashProgLookup(t *testing.T) {
	m := newMap(t, hashSpec(4, 12, 8), newFakeEnv())
	defer m.Release()
	pm := progMap(t, m)
	if v := pm.LookupProg(le32(1), 0); v != nil {
		t.Errorf("LookupProg of an absent key = %x", v)
	}
	wantErr(t, "insert", nil, m.Update(le32(1), []byte("abcdefghijkl"), linux.BPF_ANY))
	v := pm.LookupProg(le32(1), 0)
	if len(v) != 12 || string(v) != "abcdefghijkl" {
		t.Fatalf("LookupProg = %q", v)
	}
	if !aligned8(v) {
		t.Errorf("value is not 8-byte aligned")
	}
	// The cpu argument is ignored by a plain hash.
	if v2 := pm.LookupProg(le32(1), 3); string(v2) != "abcdefghijkl" {
		t.Errorf("LookupProg(cpu 3) = %q", v2)
	}
	// A program's write is visible to userspace.
	copy(v, "ABCDEFGHIJKL")
	out := make([]byte, 12)
	wantErr(t, "lookup", nil, m.Lookup(le32(1), out, 0))
	if string(out) != "ABCDEFGHIJKL" {
		t.Errorf("lookup after a program write = %q", out)
	}
	// UpdateProg and DeleteProg behave as the syscall versions.
	wantErr(t, "UpdateProg NOEXIST", linuxerr.EEXIST, pm.UpdateProg(le32(1), []byte("012345678901"), linux.BPF_NOEXIST, 0))
	wantErr(t, "UpdateProg bad flags", linuxerr.EINVAL, pm.UpdateProg(le32(1), []byte("012345678901"), 3, 0))
	wantErr(t, "UpdateProg", nil, pm.UpdateProg(le32(2), []byte("012345678901"), linux.BPF_NOEXIST, 0))
	if v := pm.LookupProg(le32(2), 0); string(v) != "012345678901" {
		t.Errorf("after UpdateProg: %q", v)
	}
	wantErr(t, "DeleteProg", nil, pm.DeleteProg(le32(2)))
	wantErr(t, "DeleteProg again", linuxerr.ENOENT, pm.DeleteProg(le32(2)))
	if pm.LookupProg(le32(2), 0) != nil {
		t.Error("deleted key still found")
	}
}

// A slice a program holds keeps its value when the element is deleted, and a
// re-insert does not reuse the memory; overwrites are in place.
func TestHashHeldValueStability(t *testing.T) {
	m := newMap(t, hashSpec(4, 8, 2), newFakeEnv())
	defer m.Release()
	pm := progMap(t, m)
	k := le32(5)
	wantErr(t, "insert", nil, m.Update(k, le64(111), linux.BPF_ANY))
	held := pm.LookupProg(k, 0)

	wantErr(t, "overwrite", nil, m.Update(k, le64(222), linux.BPF_ANY))
	if get64(held) != 222 {
		t.Errorf("held slice after overwrite = %d, want 222 (in place)", get64(held))
	}
	if again := pm.LookupProg(k, 0); &again[0] != &held[0] {
		t.Errorf("an overwrite moved the value")
	}

	wantErr(t, "delete", nil, m.Delete(k))
	if get64(held) != 222 {
		t.Errorf("held slice after delete = %d, want 222", get64(held))
	}
	wantErr(t, "re-insert", nil, m.Update(k, le64(333), linux.BPF_ANY))
	fresh := pm.LookupProg(k, 0)
	if &fresh[0] == &held[0] {
		t.Errorf("re-insert reused the memory a program may still hold")
	}
	if get64(held) != 222 || get64(fresh) != 333 {
		t.Errorf("held = %d, fresh = %d, want 222 and 333", get64(held), get64(fresh))
	}
	// Fill and empty the map again: still not reused.
	wantErr(t, "delete", nil, m.Delete(k))
	for i := uint32(10); i < 12; i++ {
		wantErr(t, "insert", nil, m.Update(le32(i), le64(uint64(i)), linux.BPF_ANY))
		if v := pm.LookupProg(le32(i), 0); &v[0] == &held[0] || &v[0] == &fresh[0] {
			t.Errorf("value memory of a deleted element was reused")
		}
	}
	if get64(held) != 222 || get64(fresh) != 333 {
		t.Errorf("held values changed: %d, %d", get64(held), get64(fresh))
	}
}

// LookupProg runs per packet: it must not allocate.
func TestHashLookupProgAllocs(t *testing.T) {
	m := newMap(t, hashSpec(8, 16, 64), newFakeEnv())
	defer m.Release()
	pm := progMap(t, m)
	for i := uint64(0); i < 40; i++ {
		wantErr(t, "insert", nil, m.Update(le64(i), make([]byte, 16), linux.BPF_ANY))
	}
	hit, miss := le64(7), le64(1000)
	if n := testing.AllocsPerRun(200, func() {
		if pm.LookupProg(hit, 0) == nil || pm.LookupProg(miss, 0) != nil {
			panic("unexpected lookup result")
		}
	}); n != 0 {
		t.Errorf("LookupProg allocates %v times per run", n)
	}
}

// Atomic adds from many goroutines (the interpreter's BPF_ATOMIC add on a
// map value) lose nothing, also while userspace reads the value.
func TestHashConcurrentAtomicAdd(t *testing.T) {
	const workers, iters = 8, 20000
	m := newMap(t, hashSpec(4, 16, 4), newFakeEnv())
	defer m.Release()
	pm := progMap(t, m)
	wantErr(t, "insert", nil, m.Update(le32(1), make([]byte, 16), linux.BPF_ANY))
	var wg sync.WaitGroup
	stop := make(chan struct{})
	var readers sync.WaitGroup
	readers.Add(1)
	go func() {
		defer readers.Done()
		buf := make([]byte, 16)
		for {
			select {
			case <-stop:
				return
			default:
				_ = m.Lookup(le32(1), buf, 0)
			}
		}
	}()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				v := pm.LookupProg(le32(1), 0)
				atomic.AddUint64(wordPtr(v), 1)
				atomic.AddUint64(wordPtr(v[8:]), 2)
			}
		}()
	}
	wg.Wait()
	close(stop)
	readers.Wait()
	out := make([]byte, 16)
	wantErr(t, "lookup", nil, m.Lookup(le32(1), out, 0))
	if get64(out) != workers*iters || get64(out[8:]) != 2*workers*iters {
		t.Errorf("sums = %d, %d, want %d, %d", get64(out), get64(out[8:]), workers*iters, 2*workers*iters)
	}
}

// Concurrent inserts, deletes, lookups and walks on overlapping keys end in a
// consistent map.
func TestHashConcurrentChurn(t *testing.T) {
	m := newMap(t, hashSpec(4, 4, 256), newFakeEnv())
	defer m.Release()
	pm := progMap(t, m)
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(w uint32) {
			defer wg.Done()
			for i := uint32(0); i < 5000; i++ {
				k := le32((i*7 + w) % 128)
				switch i % 4 {
				case 0:
					_ = m.Update(k, le32(i), linux.BPF_ANY)
				case 1:
					_ = m.Delete(k)
				case 2:
					_ = pm.LookupProg(k, 0)
				default:
					_ = m.NextKey(k, make([]byte, 4))
				}
			}
		}(uint32(w))
	}
	wg.Wait()
	keys := walk(t, m, 1000)
	seen := map[uint32]bool{}
	for _, k := range keys {
		if seen[get32(k)] {
			t.Fatalf("key %d visited twice", get32(k))
		}
		seen[get32(k)] = true
	}
	for k := range seen {
		wantErr(t, "lookup", nil, m.Lookup(le32(k), make([]byte, 4), 0))
	}
}

func TestHashBadBuffers(t *testing.T) {
	m := newMap(t, hashSpec(4, 8, 4), newFakeEnv())
	defer m.Release()
	var bad *errors.Error = linuxerr.EINVAL
	wantErr(t, "short key", bad, m.Update(make([]byte, 3), le64(1), 0))
	wantErr(t, "short value", bad, m.Update(le32(1), make([]byte, 4), 0))
	wantErr(t, "short key lookup", bad, m.Lookup(make([]byte, 5), make([]byte, 8), 0))
}

// Per-CPU hash.

func pcpuHash(t *testing.T, value, max uint32) (maps.Map, maps.ProgMap) {
	m := newMap(t, spec(linux.BPF_MAP_TYPE_PERCPU_HASH, 4, value, max, 0), newFakeEnv())
	return m, progMap(t, m)
}

func slots(vals ...uint64) []byte {
	var b []byte
	for _, v := range vals {
		b = append(b, le64(v)...)
	}
	return b
}

// Ported from test_maps.c test_hashmap_percpu.
func TestPercpuHashSelftest(t *testing.T) {
	m, _ := pcpuHash(t, 8, 2)
	defer m.Release()
	vals := slots(100, 101, 102, 103)
	buf := make([]byte, testNCPU*8)
	wantErr(t, "insert", nil, m.Update(le32(1), vals, linux.BPF_ANY))
	wantErr(t, "NOEXIST", linuxerr.EEXIST, m.Update(le32(1), vals, linux.BPF_NOEXIST))
	wantErr(t, "flags -1", linuxerr.EINVAL, m.Update(le32(1), vals, ^uint64(0)))
	wantErr(t, "lookup", nil, m.Lookup(le32(1), buf, 0))
	if !eq(buf, vals) {
		t.Errorf("lookup = %x, want %x", buf, vals)
	}
	wantErr(t, "lookup missing", linuxerr.ENOENT, m.Lookup(le32(2), buf, 0))
	wantErr(t, "EXIST missing", linuxerr.ENOENT, m.Update(le32(2), vals, linux.BPF_EXIST))
	wantErr(t, "NOEXIST 2", nil, m.Update(le32(2), vals, linux.BPF_NOEXIST))
	wantErr(t, "full", linuxerr.E2BIG, m.Update(le32(0), vals, linux.BPF_NOEXIST))
	wantErr(t, "delete missing", linuxerr.ENOENT, m.Delete(le32(0)))
	if got := walk(t, m, 5); len(got) != 2 {
		t.Errorf("walk visits %d keys", len(got))
	}
	wantErr(t, "EXIST", nil, m.Update(le32(1), vals, linux.BPF_EXIST))
	wantErr(t, "delete 1", nil, m.Delete(le32(1)))
	wantErr(t, "delete 2", nil, m.Delete(le32(2)))
	wantErr(t, "delete 2 again", linuxerr.ENOENT, m.Delete(le32(2)))
}

func TestPercpuHashLayout(t *testing.T) {
	// Value size 12: userspace sees NCPU * 16 bytes, each slot 16 wide.
	m, pm := pcpuHash(t, 12, 4)
	defer m.Release()
	if got := m.ValueSizeUser(); got != testNCPU*16 {
		t.Fatalf("ValueSizeUser = %d", got)
	}
	user := make([]byte, testNCPU*16)
	for i := range user {
		user[i] = byte(i + 1)
	}
	wantErr(t, "insert", nil, m.Update(le32(1), user, linux.BPF_ANY))
	// Linux copies value_size bytes of each slot: the padding stays zero.
	want := append([]byte(nil), user...)
	for cpu := 0; cpu < testNCPU; cpu++ {
		clear(want[cpu*16+12 : cpu*16+16])
	}
	out := make([]byte, testNCPU*16)
	wantErr(t, "lookup", nil, m.Lookup(le32(1), out, 0))
	if !eq(out, want) {
		t.Errorf("lookup = %x\nwant     %x", out, want)
	}
	for cpu := 0; cpu < testNCPU; cpu++ {
		v := pm.LookupProg(le32(1), cpu)
		if len(v) != 12 || !eq(v, user[cpu*16:cpu*16+12]) {
			t.Errorf("cpu %d slot = %x, want %x", cpu, v, user[cpu*16:cpu*16+12])
		}
		if !aligned8(v) {
			t.Errorf("cpu %d slot is not 8-byte aligned", cpu)
		}
	}
	// Slots do not alias.
	a, b := pm.LookupProg(le32(1), 0), pm.LookupProg(le32(1), 1)
	b0 := b[0]
	a[0] ^= 0xFF
	if b[0] != b0 {
		t.Errorf("cpu slots alias")
	}
	if v := pm.LookupProg(le32(1), testNCPU); v != nil {
		t.Errorf("LookupProg with cpu == NCPU = %x, want nil", v)
	}
	if v := pm.LookupProg(le32(1), -1); v != nil {
		t.Errorf("LookupProg with cpu -1 = %x, want nil", v)
	}
}

func TestPercpuHashProgUpdate(t *testing.T) {
	m, pm := pcpuHash(t, 8, 4)
	defer m.Release()
	// A program's insert sets only its CPU's slot; the others are zero.
	wantErr(t, "insert from cpu 2", nil, pm.UpdateProg(le32(1), le64(77), linux.BPF_NOEXIST, 2))
	out := make([]byte, testNCPU*8)
	wantErr(t, "lookup", nil, m.Lookup(le32(1), out, 0))
	if want := slots(0, 0, 77, 0); !eq(out, want) {
		t.Errorf("after the insert: %x, want %x", out, want)
	}
	// A program's overwrite touches only its slot.
	wantErr(t, "update from cpu 0", nil, pm.UpdateProg(le32(1), le64(5), linux.BPF_EXIST, 0))
	wantErr(t, "update from cpu 3", nil, pm.UpdateProg(le32(1), le64(9), linux.BPF_ANY, 3))
	wantErr(t, "lookup", nil, m.Lookup(le32(1), out, 0))
	if want := slots(5, 0, 77, 9); !eq(out, want) {
		t.Errorf("after the updates: %x, want %x", out, want)
	}
	// Userspace writes every slot.
	wantErr(t, "user update", nil, m.Update(le32(1), slots(1, 2, 3, 4), linux.BPF_EXIST))
	wantErr(t, "lookup", nil, m.Lookup(le32(1), out, 0))
	if want := slots(1, 2, 3, 4); !eq(out, want) {
		t.Errorf("after the user update: %x, want %x", out, want)
	}
	wantErr(t, "NOEXIST", linuxerr.EEXIST, pm.UpdateProg(le32(1), le64(0), linux.BPF_NOEXIST, 1))
	wantErr(t, "bad flags", linuxerr.EINVAL, pm.UpdateProg(le32(1), le64(0), 3, 1))
	// BPF_F_CPU and BPF_F_ALL_CPUS are newer than the native kernel.
	wantErr(t, "BPF_F_ALL_CPUS", linuxerr.EINVAL, m.Update(le32(1), slots(1, 2, 3, 4), linux.BPF_F_ALL_CPUS))
	wantErr(t, "BPF_F_CPU", linuxerr.EINVAL, m.Update(le32(1), slots(1, 2, 3, 4), linux.BPF_F_CPU))
	wantErr(t, "lookup BPF_F_CPU", linuxerr.EINVAL, m.Lookup(le32(1), out, linux.BPF_F_CPU))
	// A program's overwrite of an absent key with EXIST fails.
	wantErr(t, "EXIST absent", linuxerr.ENOENT, pm.UpdateProg(le32(9), le64(1), linux.BPF_EXIST, 0))
}

// A slice held for a per-CPU slot survives delete and overwrite.
func TestPercpuHashHeldValue(t *testing.T) {
	m, pm := pcpuHash(t, 8, 2)
	defer m.Release()
	wantErr(t, "insert", nil, m.Update(le32(1), slots(10, 20, 30, 40), linux.BPF_ANY))
	held := pm.LookupProg(le32(1), 2)
	wantErr(t, "delete", nil, m.Delete(le32(1)))
	wantErr(t, "re-insert", nil, m.Update(le32(1), slots(1, 2, 3, 4), linux.BPF_ANY))
	if get64(held) != 30 {
		t.Errorf("held slot = %d, want 30", get64(held))
	}
	if now := pm.LookupProg(le32(1), 2); &now[0] == &held[0] || get64(now) != 3 {
		t.Errorf("re-insert reused the old element")
	}
}

// A racing atomic add on one CPU's slot and a program update on another's.
func TestPercpuHashConcurrentAtomicAdd(t *testing.T) {
	const iters = 20000
	m, pm := pcpuHash(t, 8, 2)
	defer m.Release()
	wantErr(t, "insert", nil, m.Update(le32(1), slots(0, 0, 0, 0), linux.BPF_ANY))
	var wg sync.WaitGroup
	for cpu := 0; cpu < testNCPU; cpu++ {
		for w := 0; w < 2; w++ { // two goroutines share a slot
			wg.Add(1)
			go func(cpu int) {
				defer wg.Done()
				for i := 0; i < iters; i++ {
					atomic.AddUint64(wordPtr(pm.LookupProg(le32(1), cpu)), 1)
				}
			}(cpu)
		}
	}
	wg.Wait()
	out := make([]byte, testNCPU*8)
	wantErr(t, "lookup", nil, m.Lookup(le32(1), out, 0))
	if want := slots(2*iters, 2*iters, 2*iters, 2*iters); !eq(out, want) {
		t.Errorf("sums = %x, want %x", out, want)
	}
}

func TestHashRelease(t *testing.T) {
	f := newFakeEnv()
	m := newMap(t, hashSpec(4, 8, 32), f)
	pm := progMap(t, m)
	wantErr(t, "insert", nil, m.Update(le32(1), le64(7), 0))
	held := pm.LookupProg(le32(1), 0)
	f.checkAccounting(t, m) // releases
	if get64(held) != 7 {
		t.Errorf("a held value changed on Release")
	}
}

// Benchmarks: LookupProg runs per packet in the hooks.

func BenchmarkHashLookupProg(b *testing.B) {
	f := newFakeEnv()
	m, err := maps.New(hashSpec(8, 16, 1024), f.env())
	if err != nil {
		b.Fatal(err)
	}
	defer m.Release()
	pm := m.(maps.ProgMap)
	for i := uint64(0); i < 512; i++ {
		if err := m.Update(le64(i), make([]byte, 16), linux.BPF_ANY); err != nil {
			b.Fatal(err)
		}
	}
	keys := make([][]byte, 512)
	for i := range keys {
		keys[i] = le64(uint64(i))
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if pm.LookupProg(keys[i&511], 0) == nil {
			b.Fatal("missing")
		}
	}
}

func BenchmarkArrayLookupProg(b *testing.B) {
	f := newFakeEnv()
	m, err := maps.New(spec(linux.BPF_MAP_TYPE_ARRAY, 4, 16, 1024, 0), f.env())
	if err != nil {
		b.Fatal(err)
	}
	defer m.Release()
	pm := m.(maps.ProgMap)
	keys := make([][]byte, 1024)
	for i := range keys {
		keys[i] = le32(uint32(i))
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if pm.LookupProg(keys[i&1023], 0) == nil {
			b.Fatal("missing")
		}
	}
}
