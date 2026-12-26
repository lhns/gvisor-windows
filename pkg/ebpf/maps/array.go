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

// Arrays follow kernel/bpf/arraymap.c at Linux a79543c1.

package maps

import (
	"encoding/binary"
	"math"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// arrayMap is ARRAY and PERCPU_ARRAY: every element exists from creation.
// BPF_F_MMAPABLE is accepted as Linux does; the Sentry side refuses mmap of
// array maps.
type arrayMap struct {
	spec     Spec
	env      Env
	percpu   bool
	ncpu     int
	ew       int // words per slot
	max      uint32
	data     []uint64
	usage    uint64
	released atomic.Bool
}

func newArray(spec Spec, env Env) (Map, error) {
	percpu := spec.Type == linux.BPF_MAP_TYPE_PERCPU_ARRAY
	// array_map_alloc_check.
	if spec.MaxEntries == 0 || spec.KeySize != 4 || spec.ValueSize == 0 ||
		spec.Flags&^arrayFlagMask != 0 || !flagsAccessOK(spec.Flags) ||
		(percpu && numaNode(spec) != noNUMANode) {
		return nil, linuxerr.EINVAL
	}
	if percpu && spec.Flags&(linux.BPF_F_MMAPABLE|linux.BPF_F_INNER_MAP) != 0 {
		return nil, linuxerr.EINVAL
	}
	// Only perf event arrays take BPF_F_PRESERVE_ELEMS.
	if spec.Flags&linux.BPF_F_PRESERVE_ELEMS != 0 {
		return nil, linuxerr.EINVAL
	}
	if spec.ValueSize > math.MaxInt32 {
		return nil, linuxerr.E2BIG
	}
	elem := roundUp8(uint64(spec.ValueSize))
	if percpu && elem > pcpuMinUnitSize {
		return nil, linuxerr.E2BIG
	}
	// array_map_mem_usage.
	entries := uint64(spec.MaxEntries)
	usage := uint64(sizeofBpfArray)
	switch {
	case percpu:
		usage += entries*sizeofPtr + entries*elem*uint64(env.NCPU)
	case spec.Flags&linux.BPF_F_MMAPABLE != 0:
		usage = pageAlign(usage) + pageAlign(entries*elem)
	default:
		usage += entries * elem
	}
	if err := env.Charge(usage); err != nil {
		return nil, err
	}
	words := entries * elem / 8
	if percpu {
		words *= uint64(env.NCPU)
	}
	return &arrayMap{
		spec:   spec,
		env:    env,
		percpu: percpu,
		ncpu:   env.NCPU,
		ew:     int(elem / 8),
		max:    spec.MaxEntries,
		data:   newWords(int(words)),
		usage:  usage,
	}, nil
}

func (a *arrayMap) Spec() Spec          { return a.spec }
func (a *arrayMap) Flags() uint32       { return a.spec.Flags }
func (a *arrayMap) MemoryUsage() uint64 { return a.usage }

func (a *arrayMap) ValueSizeUser() uint32 {
	if a.percpu {
		return uint32(a.ncpu * a.ew * 8)
	}
	return a.spec.ValueSize
}

func (a *arrayMap) Release() {
	if a.released.CompareAndSwap(false, true) {
		a.env.Uncharge(a.usage)
	}
}

func (a *arrayMap) slot(idx uint32, cpu int) []uint64 {
	if !a.percpu {
		return a.data[int(idx)*a.ew : (int(idx)+1)*a.ew]
	}
	return a.data[(int(idx)*a.ncpu+cpu)*a.ew : (int(idx)*a.ncpu+cpu+1)*a.ew]
}

func (a *arrayMap) index(key []byte) (uint32, bool) {
	if len(key) != 4 {
		return 0, false
	}
	return binary.NativeEndian.Uint32(key), true
}

func (a *arrayMap) Lookup(key, value []byte, flags uint64) error {
	idx, ok := a.index(key)
	if flags != 0 || !ok || len(value) != int(a.ValueSizeUser()) {
		return linuxerr.EINVAL
	}
	if idx >= a.max {
		return linuxerr.ENOENT
	}
	if !a.percpu {
		loadValue(value, a.slot(idx, 0))
		return nil
	}
	w := a.ew * 8
	for c := 0; c < a.ncpu; c++ {
		loadValue(value[c*w:(c+1)*w], a.slot(idx, c))
	}
	return nil
}

func (a *arrayMap) update(key, value []byte, flags uint64, user bool, cpu int) error {
	idx, ok := a.index(key)
	want := int(a.spec.ValueSize)
	if user {
		want = int(a.ValueSizeUser())
	}
	if !ok || !updateFlagsOK(flags) || len(value) != want || (!user && a.percpu && (cpu < 0 || cpu >= a.ncpu)) {
		return linuxerr.EINVAL
	}
	if idx >= a.max {
		return linuxerr.E2BIG
	}
	if flags == linux.BPF_NOEXIST {
		return linuxerr.EEXIST
	}
	vs := int(a.spec.ValueSize)
	switch {
	case !a.percpu:
		storeValue(a.slot(idx, 0), value)
	case user:
		w := a.ew * 8
		for c := 0; c < a.ncpu; c++ {
			storeValue(a.slot(idx, c), value[c*w:c*w+vs])
		}
	default:
		storeValue(a.slot(idx, cpu), value)
	}
	return nil
}

func (a *arrayMap) Update(key, value []byte, flags uint64) error {
	return a.update(key, value, flags, true, 0)
}

func (a *arrayMap) UpdateProg(key, value []byte, flags uint64, cpu int) error {
	return a.update(key, value, flags, false, cpu)
}

// Delete is EINVAL for every key (array_map_delete_elem).
func (a *arrayMap) Delete(key []byte) error     { return linuxerr.EINVAL }
func (a *arrayMap) DeleteProg(key []byte) error { return linuxerr.EINVAL }

func (a *arrayMap) LookupProg(key []byte, cpu int) []byte {
	idx, ok := a.index(key)
	if !ok || idx >= a.max {
		return nil
	}
	if a.percpu {
		if cpu < 0 || cpu >= a.ncpu {
			return nil
		}
		return bytesOf(a.slot(idx, cpu), int(a.spec.ValueSize))
	}
	return bytesOf(a.slot(idx, 0), int(a.spec.ValueSize))
}

// NextKey is bpf_array_get_next_key.
func (a *arrayMap) NextKey(key, next []byte) error {
	if len(next) != 4 || (key != nil && len(key) != 4) {
		return linuxerr.EINVAL
	}
	idx := uint32(math.MaxUint32)
	if key != nil {
		idx = binary.NativeEndian.Uint32(key)
	}
	switch {
	case idx >= a.max:
		binary.NativeEndian.PutUint32(next, 0)
	case idx == a.max-1:
		return linuxerr.ENOENT
	default:
		binary.NativeEndian.PutUint32(next, idx+1)
	}
	return nil
}
