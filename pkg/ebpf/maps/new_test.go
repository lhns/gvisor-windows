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
	"fmt"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
	"gvisor.dev/gvisor/pkg/errors"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// Kernel limits as the port source gives them (see the named constants in
// the implementation): KMALLOC_MAX_SIZE 4 MiB, sizeof(struct htab_elem_lru)
// 48, PCPU_MIN_UNIT_SIZE 32 KiB.
const (
	kmallocMax  = 4 << 20
	htabElemLRU = 48
	pcpuMin     = 32 << 10
	noNode      = 0xFFFFFFFF // NUMA_NO_NODE as a u32 numa_node
)

// allocCase is one MAP_CREATE: base is the valid spec, mod the one change.
type allocCase struct {
	name string
	base maps.Spec
	mod  func(*maps.Spec)
	want *errors.Error // nil: accepted
}

func spec(typ linux.BPFMapType, key, value, max, flags uint32) maps.Spec {
	return maps.Spec{Type: typ, KeySize: key, ValueSize: value, MaxEntries: max, Flags: flags}
}

func runAllocCases(t *testing.T, cases []allocCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := c.base
			c.mod(&s)
			f := newFakeEnv()
			m, err := maps.New(s, f.env())
			wantErr(t, "New", c.want, err)
			if c.want != nil {
				if m != nil {
					t.Errorf("New returned a map with an error")
				}
				// A rejected spec never reaches the memory cap.
				if len(f.eventLog()) != 0 && !linuxerr.Equals(linuxerr.ENOMEM, err) {
					t.Errorf("rejected spec touched the environment: %v", f.eventLog())
				}
				return
			}
			if m == nil {
				t.Fatal("no map")
			}
			m.Release()
		})
	}
}

func TestAllocUnsupportedTypes(t *testing.T) {
	for _, typ := range []linux.BPFMapType{
		linux.BPF_MAP_TYPE_UNSPEC, linux.BPF_MAP_TYPE_PROG_ARRAY, linux.BPF_MAP_TYPE_PERF_EVENT_ARRAY,
		linux.BPF_MAP_TYPE_STACK_TRACE, linux.BPF_MAP_TYPE_CGROUP_ARRAY, linux.BPF_MAP_TYPE_LRU_HASH,
		linux.BPF_MAP_TYPE_LRU_PERCPU_HASH, linux.BPF_MAP_TYPE_LPM_TRIE, linux.BPF_MAP_TYPE_ARRAY_OF_MAPS,
		linux.BPF_MAP_TYPE_HASH_OF_MAPS, linux.BPF_MAP_TYPE_DEVMAP, linux.BPF_MAP_TYPE_SOCKMAP,
		linux.BPF_MAP_TYPE_QUEUE, linux.BPF_MAP_TYPE_STACK, linux.BPF_MAP_TYPE_BLOOM_FILTER,
		linux.BPF_MAP_TYPE_USER_RINGBUF, linux.BPF_MAP_TYPE_RHASH, linux.BPFMapType(1000),
	} {
		_, err := maps.New(spec(typ, 4, 4, 4, 0), newFakeEnv().env())
		wantErr(t, fmt.Sprintf("type %d", typ), linuxerr.EINVAL, err)
	}
}

func TestAllocHash(t *testing.T) {
	base := spec(linux.BPF_MAP_TYPE_HASH, 4, 8, 16, 0)
	pbase := spec(linux.BPF_MAP_TYPE_PERCPU_HASH, 4, 8, 16, 0)
	cases := []allocCase{
		{"valid", base, func(s *maps.Spec) {}, nil},
		{"valid percpu", pbase, func(s *maps.Spec) {}, nil},
		{"max_entries 0", base, func(s *maps.Spec) { s.MaxEntries = 0 }, linuxerr.EINVAL},
		{"key_size 0", base, func(s *maps.Spec) { s.KeySize = 0 }, linuxerr.EINVAL},
		{"value_size 0", base, func(s *maps.Spec) { s.ValueSize = 0 }, linuxerr.EINVAL},
		{"percpu max_entries 0", pbase, func(s *maps.Spec) { s.MaxEntries = 0 }, linuxerr.EINVAL},
		{"percpu key_size 0", pbase, func(s *maps.Spec) { s.KeySize = 0 }, linuxerr.EINVAL},
		{"percpu value_size 0", pbase, func(s *maps.Spec) { s.ValueSize = 0 }, linuxerr.EINVAL},
		{"unknown flag bit", base, func(s *maps.Spec) { s.Flags = 1 << 30 }, linuxerr.EINVAL},
		{"MMAPABLE", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_MMAPABLE }, linuxerr.EINVAL},
		{"PRESERVE_ELEMS", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_PRESERVE_ELEMS }, linuxerr.EINVAL},
		{"INNER_MAP", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_INNER_MAP }, linuxerr.EINVAL},
		{"CLONE", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_CLONE }, linuxerr.EINVAL},
		{"NO_COMMON_LRU without LRU", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_NO_COMMON_LRU }, linuxerr.EINVAL},
		{"RDONLY_PROG and WRONLY_PROG", base, func(s *maps.Spec) {
			s.Flags = linux.BPF_F_RDONLY_PROG | linux.BPF_F_WRONLY_PROG
		}, linuxerr.EINVAL},
		{"numa node 1 (one node)", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_NUMA_NODE; s.NumaNode = 1 }, linuxerr.EINVAL},
		{"numa node 0 percpu", pbase, func(s *maps.Spec) { s.Flags = linux.BPF_F_NUMA_NODE; s.NumaNode = 0 }, linuxerr.EINVAL},
		{"key+value at the kmalloc limit", base, func(s *maps.Spec) {
			s.KeySize = 4
			s.ValueSize = kmallocMax - htabElemLRU - 4
		}, linuxerr.E2BIG},
		{"key alone over the limit", base, func(s *maps.Spec) { s.KeySize = kmallocMax; s.ValueSize = 1 }, linuxerr.E2BIG},
		{"key+value overflow u32", base, func(s *maps.Spec) { s.KeySize = 0xFFFFFFFF; s.ValueSize = 0xFFFFFFFF }, linuxerr.E2BIG},
		{"percpu value over PCPU_MIN_UNIT_SIZE", pbase, func(s *maps.Spec) { s.ValueSize = pcpuMin + 1 }, linuxerr.E2BIG},
		{"max_entries needs more buckets than fit", base, func(s *maps.Spec) { s.MaxEntries = 1<<28 + 1 }, linuxerr.E2BIG},
		{"max_entries 2^31+1", base, func(s *maps.Spec) { s.MaxEntries = 1<<31 + 1 }, linuxerr.E2BIG},
		// Accepted attributes.
		{"key+value one below the limit", base, func(s *maps.Spec) {
			s.KeySize = 4
			s.ValueSize = kmallocMax - htabElemLRU - 4 - 1
			s.MaxEntries = 1
		}, nil},
		{"NO_PREALLOC", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_NO_PREALLOC }, nil},
		{"ZERO_SEED", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_ZERO_SEED }, nil},
		{"RDONLY", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_RDONLY }, nil},
		{"WRONLY", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_WRONLY }, nil},
		{"RDONLY_PROG", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_RDONLY_PROG }, nil},
		{"WRONLY_PROG", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_WRONLY_PROG }, nil},
		{"numa node 0", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_NUMA_NODE; s.NumaNode = 0 }, nil},
		{"numa node -1", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_NUMA_NODE; s.NumaNode = noNode }, nil},
		{"numa node -1 percpu", pbase, func(s *maps.Spec) { s.Flags = linux.BPF_F_NUMA_NODE; s.NumaNode = noNode }, nil},
		{"numa_node ignored without the flag", base, func(s *maps.Spec) { s.NumaNode = 7 }, nil},
		{"percpu value rounds up to exactly the limit", pbase, func(s *maps.Spec) { s.ValueSize = pcpuMin - 7; s.MaxEntries = 1 }, nil},
		{"percpu value at PCPU_MIN_UNIT_SIZE", pbase, func(s *maps.Spec) { s.ValueSize = pcpuMin; s.MaxEntries = 1 }, nil},
		{"big key (test_maps.c test_map_large)", base, func(s *maps.Spec) { s.KeySize = 4112; s.ValueSize = 4 }, nil},
	}
	runAllocCases(t, cases)
}

func TestAllocArray(t *testing.T) {
	base := spec(linux.BPF_MAP_TYPE_ARRAY, 4, 8, 16, 0)
	pbase := spec(linux.BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 16, 0)
	cases := []allocCase{
		{"valid", base, func(s *maps.Spec) {}, nil},
		{"valid percpu", pbase, func(s *maps.Spec) {}, nil},
		{"max_entries 0", base, func(s *maps.Spec) { s.MaxEntries = 0 }, linuxerr.EINVAL},
		{"key_size 3", base, func(s *maps.Spec) { s.KeySize = 3 }, linuxerr.EINVAL},
		{"key_size 8", base, func(s *maps.Spec) { s.KeySize = 8 }, linuxerr.EINVAL},
		{"key_size 0", base, func(s *maps.Spec) { s.KeySize = 0 }, linuxerr.EINVAL},
		{"value_size 0", base, func(s *maps.Spec) { s.ValueSize = 0 }, linuxerr.EINVAL},
		{"percpu key_size 8", pbase, func(s *maps.Spec) { s.KeySize = 8 }, linuxerr.EINVAL},
		{"percpu value_size 0", pbase, func(s *maps.Spec) { s.ValueSize = 0 }, linuxerr.EINVAL},
		{"NO_PREALLOC", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_NO_PREALLOC }, linuxerr.EINVAL},
		{"ZERO_SEED", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_ZERO_SEED }, linuxerr.EINVAL},
		{"unknown flag bit", base, func(s *maps.Spec) { s.Flags = 1 << 30 }, linuxerr.EINVAL},
		{"PRESERVE_ELEMS (perf event arrays only)", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_PRESERVE_ELEMS }, linuxerr.EINVAL},
		{"percpu MMAPABLE", pbase, func(s *maps.Spec) { s.Flags = linux.BPF_F_MMAPABLE }, linuxerr.EINVAL},
		{"percpu INNER_MAP", pbase, func(s *maps.Spec) { s.Flags = linux.BPF_F_INNER_MAP }, linuxerr.EINVAL},
		{"RDONLY_PROG and WRONLY_PROG", base, func(s *maps.Spec) {
			s.Flags = linux.BPF_F_RDONLY_PROG | linux.BPF_F_WRONLY_PROG
		}, linuxerr.EINVAL},
		{"numa node 1", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_NUMA_NODE; s.NumaNode = 1 }, linuxerr.EINVAL},
		{"percpu numa node 0", pbase, func(s *maps.Spec) { s.Flags = linux.BPF_F_NUMA_NODE; s.NumaNode = 0 }, linuxerr.EINVAL},
		{"value_size over INT_MAX", base, func(s *maps.Spec) { s.ValueSize = 1 << 31; s.MaxEntries = 1 }, linuxerr.E2BIG},
		{"percpu value_size over PCPU_MIN_UNIT_SIZE", pbase, func(s *maps.Spec) { s.ValueSize = pcpuMin + 1 }, linuxerr.E2BIG},
		{"percpu value_size rounds up to exactly the limit", pbase, func(s *maps.Spec) { s.ValueSize = pcpuMin - 7; s.MaxEntries = 1 }, nil},
		{"percpu value_size rounds up past the limit", pbase, func(s *maps.Spec) { s.ValueSize = pcpuMin + 1 }, linuxerr.E2BIG},
		// Accepted attributes.
		{"MMAPABLE (mmap itself is refused by the Sentry)", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_MMAPABLE }, nil},
		{"INNER_MAP", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_INNER_MAP }, nil},
		{"RDONLY", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_RDONLY }, nil},
		{"WRONLY_PROG", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_WRONLY_PROG }, nil},
		{"numa node 0", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_NUMA_NODE; s.NumaNode = 0 }, nil},
		{"percpu numa node -1", pbase, func(s *maps.Spec) { s.Flags = linux.BPF_F_NUMA_NODE; s.NumaNode = noNode }, nil},
		{"percpu value_size at PCPU_MIN_UNIT_SIZE", pbase, func(s *maps.Spec) { s.ValueSize = pcpuMin; s.MaxEntries = 1 }, nil},
		{"value_size 1", base, func(s *maps.Spec) { s.ValueSize = 1 }, nil},
	}
	runAllocCases(t, cases)
}

func TestAllocDevmapHash(t *testing.T) {
	base := spec(linux.BPF_MAP_TYPE_DEVMAP_HASH, 4, 4, 16, 0)
	cases := []allocCase{
		{"valid 4", base, func(s *maps.Spec) {}, nil},
		{"valid 8", base, func(s *maps.Spec) { s.ValueSize = 8 }, nil},
		{"max_entries 0", base, func(s *maps.Spec) { s.MaxEntries = 0 }, linuxerr.EINVAL},
		{"key_size 8", base, func(s *maps.Spec) { s.KeySize = 8 }, linuxerr.EINVAL},
		{"key_size 0", base, func(s *maps.Spec) { s.KeySize = 0 }, linuxerr.EINVAL},
		{"value_size 0", base, func(s *maps.Spec) { s.ValueSize = 0 }, linuxerr.EINVAL},
		{"value_size 3", base, func(s *maps.Spec) { s.ValueSize = 3 }, linuxerr.EINVAL},
		{"value_size 5", base, func(s *maps.Spec) { s.ValueSize = 5 }, linuxerr.EINVAL},
		{"value_size 12", base, func(s *maps.Spec) { s.ValueSize = 12 }, linuxerr.EINVAL},
		{"NO_PREALLOC", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_NO_PREALLOC }, linuxerr.EINVAL},
		{"RDONLY_PROG set by the caller", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_RDONLY_PROG }, linuxerr.EINVAL},
		{"WRONLY_PROG", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_WRONLY_PROG }, linuxerr.EINVAL},
		{"MMAPABLE", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_MMAPABLE }, linuxerr.EINVAL},
		{"ZERO_SEED", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_ZERO_SEED }, linuxerr.EINVAL},
		{"numa node 1", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_NUMA_NODE; s.NumaNode = 1 }, linuxerr.EINVAL},
		{"max_entries 2^31+1", base, func(s *maps.Spec) { s.MaxEntries = 1<<31 + 1 }, linuxerr.EINVAL},
		{"RDONLY", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_RDONLY }, nil},
		{"WRONLY", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_WRONLY }, nil},
		{"numa node 0", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_NUMA_NODE; s.NumaNode = 0 }, nil},
	}
	runAllocCases(t, cases)
}

func TestAllocRingbuf(t *testing.T) {
	base := spec(linux.BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0)
	cases := []allocCase{
		{"valid 4096", base, func(s *maps.Spec) {}, nil},
		{"valid 64 KiB", base, func(s *maps.Spec) { s.MaxEntries = 65536 }, nil},
		{"numa node 0", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_NUMA_NODE }, nil},
		{"max_entries 0", base, func(s *maps.Spec) { s.MaxEntries = 0 }, linuxerr.EINVAL},
		{"max_entries not a power of 2", base, func(s *maps.Spec) { s.MaxEntries = 12288 }, linuxerr.EINVAL},
		{"max_entries 3000", base, func(s *maps.Spec) { s.MaxEntries = 3000 }, linuxerr.EINVAL},
		{"power of 2, not page aligned", base, func(s *maps.Spec) { s.MaxEntries = 2048 }, linuxerr.EINVAL},
		{"max_entries 1", base, func(s *maps.Spec) { s.MaxEntries = 1 }, linuxerr.EINVAL},
		{"key_size", base, func(s *maps.Spec) { s.KeySize = 4 }, linuxerr.EINVAL},
		{"value_size", base, func(s *maps.Spec) { s.ValueSize = 4 }, linuxerr.EINVAL},
		{"NO_PREALLOC", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_NO_PREALLOC }, linuxerr.EINVAL},
		{"RDONLY_PROG", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_RDONLY_PROG }, linuxerr.EINVAL},
		{"MMAPABLE", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_MMAPABLE }, linuxerr.EINVAL},
		{"unknown flag bit", base, func(s *maps.Spec) { s.Flags = 1 << 30 }, linuxerr.EINVAL},
		{"RB_OVERWRITE (newer than the native kernel)", base, func(s *maps.Spec) { s.Flags = 1 << 19 }, linuxerr.EINVAL},
		{"numa node 1", base, func(s *maps.Spec) { s.Flags = linux.BPF_F_NUMA_NODE; s.NumaNode = 1 }, linuxerr.EINVAL},
	}
	runAllocCases(t, cases)
}

// Charge comes before any allocation, and a refused charge leaves nothing
// behind.
func TestChargeRefused(t *testing.T) {
	for _, s := range []maps.Spec{
		spec(linux.BPF_MAP_TYPE_HASH, 4, 8, 16, 0),
		spec(linux.BPF_MAP_TYPE_PERCPU_HASH, 4, 8, 16, 0),
		spec(linux.BPF_MAP_TYPE_ARRAY, 4, 8, 16, 0),
		spec(linux.BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 16, 0),
		spec(linux.BPF_MAP_TYPE_DEVMAP_HASH, 4, 4, 16, 0),
		spec(linux.BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0),
	} {
		f := newFakeEnv()
		f.limit = 0
		m, err := maps.New(s, f.env())
		wantErr(t, "New with a refused charge", linuxerr.ENOMEM, err)
		if m != nil {
			t.Errorf("type %d: map returned with an error", s.Type)
		}
		ev := f.eventLog()
		if len(ev) != 1 || ev[0] != "charge" || len(f.rings) != 0 {
			t.Errorf("type %d: events = %v, rings = %d: want exactly one refused charge", s.Type, ev, len(f.rings))
		}
	}
}

// Maps whose size alone is over the cap are refused without allocating them
// (the fake environment would otherwise OOM the runner).
func TestHugeMapsRefused(t *testing.T) {
	cases := []maps.Spec{
		spec(linux.BPF_MAP_TYPE_HASH, 4, 8, 1<<28, 0),
		spec(linux.BPF_MAP_TYPE_PERCPU_HASH, 8, 4096, 1<<20, 0),
		spec(linux.BPF_MAP_TYPE_ARRAY, 4, 1<<20, 1<<20, 0),
		spec(linux.BPF_MAP_TYPE_PERCPU_ARRAY, 4, 4096, 1<<20, 0),
		spec(linux.BPF_MAP_TYPE_DEVMAP_HASH, 4, 4, 1<<31, 0),
		spec(linux.BPF_MAP_TYPE_RINGBUF, 0, 0, 1<<31, 0),
		spec(linux.BPF_MAP_TYPE_ARRAY, 4, 1<<30, 1<<30, 0),
	}
	for _, s := range cases {
		f := newFakeEnv()
		m, err := maps.New(s, f.env())
		wantErr(t, "huge map", linuxerr.ENOMEM, err)
		if m != nil || len(f.rings) != 0 {
			t.Errorf("type %d: allocated despite the cap", s.Type)
		}
	}
}

// A failed ring allocation gives the charge back.
func TestRingbufAllocFails(t *testing.T) {
	f := newFakeEnv()
	f.allocFail = linuxerr.ENOMEM
	_, err := maps.New(spec(linux.BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0), f.env())
	wantErr(t, "New", linuxerr.ENOMEM, err)
	if got := f.eventLog(); len(got) != 3 || got[0] != "charge" || got[1] != "alloc" || got[2] != "uncharge" {
		t.Errorf("events = %v, want charge, alloc, uncharge", got)
	}
	if f.used != 0 {
		t.Errorf("used = %d after a failed create", f.used)
	}
}

// Every type is charged its MemoryUsage once and uncharged the same amount on
// Release.
func TestAccounting(t *testing.T) {
	for _, s := range []maps.Spec{
		spec(linux.BPF_MAP_TYPE_HASH, 4, 8, 16, 0),
		spec(linux.BPF_MAP_TYPE_HASH, 4, 8, 16, linux.BPF_F_NO_PREALLOC),
		spec(linux.BPF_MAP_TYPE_PERCPU_HASH, 4, 12, 16, 0),
		spec(linux.BPF_MAP_TYPE_ARRAY, 4, 8, 16, 0),
		spec(linux.BPF_MAP_TYPE_ARRAY, 4, 8, 16, linux.BPF_F_MMAPABLE),
		spec(linux.BPF_MAP_TYPE_PERCPU_ARRAY, 4, 12, 16, 0),
		spec(linux.BPF_MAP_TYPE_DEVMAP_HASH, 4, 4, 16, 0),
		spec(linux.BPF_MAP_TYPE_RINGBUF, 0, 0, 8192, 0),
	} {
		f := newFakeEnv()
		m := newMap(t, s, f)
		f.checkAccounting(t, m)
		if f.used != 0 {
			t.Errorf("type %d flags %#x: %d bytes still charged", s.Type, s.Flags, f.used)
		}
	}
}

// MemoryUsage grows with what the map preallocates.
func TestMemoryUsageScales(t *testing.T) {
	use := func(s maps.Spec) uint64 {
		m := newMap(t, s, newFakeEnv())
		defer m.Release()
		return m.MemoryUsage()
	}
	if a, b := use(spec(linux.BPF_MAP_TYPE_HASH, 4, 8, 16, 0)), use(spec(linux.BPF_MAP_TYPE_HASH, 4, 8, 1024, 0)); a >= b {
		t.Errorf("hash usage does not grow with max_entries: %d, %d", a, b)
	}
	a := use(spec(linux.BPF_MAP_TYPE_ARRAY, 4, 8, 1000, 0))
	if a < 8000 {
		t.Errorf("array usage %d is below its element bytes", a)
	}
	p := use(spec(linux.BPF_MAP_TYPE_PERCPU_ARRAY, 4, 12, 1000, 0))
	if p < 1000*16*testNCPU {
		t.Errorf("percpu array usage %d is below ncpu * round_up(value, 8) * entries", p)
	}
	ph := use(spec(linux.BPF_MAP_TYPE_PERCPU_HASH, 4, 12, 1000, 0))
	if ph < 1000*16*testNCPU {
		t.Errorf("percpu hash usage %d is below ncpu * round_up(value, 8) * entries", ph)
	}
	r := use(spec(linux.BPF_MAP_TYPE_RINGBUF, 0, 0, 1<<20, 0))
	if r < 1<<20+3*4096 {
		t.Errorf("ringbuf usage %d is below its pages", r)
	}
}

func TestValueSizeUser(t *testing.T) {
	for _, c := range []struct {
		s    maps.Spec
		want uint32
	}{
		{spec(linux.BPF_MAP_TYPE_HASH, 4, 12, 4, 0), 12},
		{spec(linux.BPF_MAP_TYPE_PERCPU_HASH, 4, 12, 4, 0), testNCPU * 16},
		{spec(linux.BPF_MAP_TYPE_PERCPU_HASH, 4, 16, 4, 0), testNCPU * 16},
		{spec(linux.BPF_MAP_TYPE_ARRAY, 4, 5, 4, 0), 5},
		{spec(linux.BPF_MAP_TYPE_PERCPU_ARRAY, 4, 5, 4, 0), testNCPU * 8},
		{spec(linux.BPF_MAP_TYPE_DEVMAP_HASH, 4, 8, 4, 0), 8},
	} {
		m := newMap(t, c.s, newFakeEnv())
		if got := m.ValueSizeUser(); got != c.want {
			t.Errorf("type %d value %d: ValueSizeUser = %d, want %d", c.s.Type, c.s.ValueSize, got, c.want)
		}
		if m.Spec() != c.s {
			t.Errorf("Spec() = %+v, want %+v", m.Spec(), c.s)
		}
		wantFlags := c.s.Flags
		if c.s.Type == linux.BPF_MAP_TYPE_DEVMAP_HASH {
			wantFlags |= linux.BPF_F_RDONLY_PROG
		}
		if m.Flags() != wantFlags {
			t.Errorf("Flags() = %#x, want %#x", m.Flags(), wantFlags)
		}
		m.Release()
	}
}
