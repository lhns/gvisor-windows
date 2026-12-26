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

package maps

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// Limits and sizes of the port source (Linux a79543c1, x86-64, 4 KiB pages).
const (
	// kmallocMaxSize is KMALLOC_MAX_SIZE: 1 << (MAX_PAGE_ORDER + PAGE_SHIFT).
	kmallocMaxSize = 1 << 22
	// pcpuMinUnitSize is PCPU_MIN_UNIT_SIZE: the largest per-CPU value.
	pcpuMinUnitSize = 32 << 10
	// htabElemLRUSize is sizeof(struct htab_elem_lru), subtracted from
	// KMALLOC_MAX_SIZE in htab_map_alloc_check.
	htabElemLRUSize = 48
	// htabBucketSize is sizeof(struct bucket) (hlist head and lock).
	htabBucketSize = 16
	// maxHashBuckets is U32_MAX / sizeof(struct bucket) rounded down to a
	// power of two, the largest n_buckets htab_map_alloc accepts.
	maxHashBuckets = 1 << 28

	pageSize = 4096

	// numNUMANodes is nr_node_ids of the sandbox: one node (node 0).
	numNUMANodes = 1
	noNUMANode   = -1 // NUMA_NO_NODE

	// Sizes of the kernel structs behind each map's memory usage. They
	// depend on the kernel configuration; the figures only size the charge
	// against the sandbox's cap and are not observable otherwise.
	sizeofBpfHtab      = 640 // struct bpf_htab
	sizeofBpfArray     = 384 // struct bpf_array
	sizeofBpfDtab      = 384 // struct bpf_dtab
	sizeofDtabNetdev   = 64  // struct bpf_dtab_netdev
	sizeofRingbufMap   = 256 // struct bpf_ringbuf_map
	sizeofPtr          = 8
	sizeofHtabElemHead = 24 // hash (8) + struct htab_elem (16)
)

// Flag masks of the type's alloc checks.
const (
	accessMask = linux.BPF_F_RDONLY | linux.BPF_F_RDONLY_PROG | linux.BPF_F_WRONLY | linux.BPF_F_WRONLY_PROG

	// HTAB_CREATE_FLAG_MASK without BPF_F_NO_COMMON_LRU, which is only
	// valid for the LRU types (EINVAL for the others).
	hashFlagMask = linux.BPF_F_NO_PREALLOC | linux.BPF_F_NUMA_NODE | accessMask | linux.BPF_F_ZERO_SEED
	// ARRAY_CREATE_FLAG_MASK.
	arrayFlagMask = linux.BPF_F_NUMA_NODE | linux.BPF_F_MMAPABLE | accessMask | linux.BPF_F_PRESERVE_ELEMS | linux.BPF_F_INNER_MAP
	// DEV_CREATE_FLAG_MASK.
	devFlagMask = linux.BPF_F_NUMA_NODE | linux.BPF_F_RDONLY | linux.BPF_F_WRONLY
)

// Update flags a map accepts. BPF_F_LOCK needs a spin lock in the value and
// there are none; BPF_F_CPU and BPF_F_ALL_CPUS are newer than the kernel 7.0
// the parity cases run against, so they are EINVAL here.
func updateFlagsOK(flags uint64) bool { return flags <= linux.BPF_EXIST }

func roundUp8(n uint64) uint64 { return (n + 7) &^ 7 }

func pageAlign(n uint64) uint64 { return (n + pageSize - 1) &^ (pageSize - 1) }

// flagsAccessOK is bpf_map_flags_access_ok.
func flagsAccessOK(flags uint32) bool {
	return flags&(linux.BPF_F_RDONLY_PROG|linux.BPF_F_WRONLY_PROG) != linux.BPF_F_RDONLY_PROG|linux.BPF_F_WRONLY_PROG
}

// numaNode is bpf_map_attr_numa_node.
func numaNode(s Spec) int32 {
	if s.Flags&linux.BPF_F_NUMA_NODE != 0 {
		return int32(s.NumaNode)
	}
	return noNUMANode
}

// New validates spec as Linux's map_create and the type's map_alloc_check
// do, and creates the map. An unsupported type is EINVAL, as an unknown type
// is on Linux. The returned Map also implements ProgMap (table maps) or
// Ringbuf (RINGBUF).
//
// Checks that need the caller's credentials or attributes outside Spec stay
// with the syscall layer: BPF_F_ZERO_SEED needs CAP_SYS_ADMIN (EPERM, first
// in htab_map_alloc_check), map_extra must be 0, and BPF_F_RDONLY with
// BPF_F_WRONLY is EINVAL in bpf_get_file_flag after the map is allocated.
func New(spec Spec, env Env) (Map, error) {
	// map_create_alloc: the NUMA node must exist.
	if n := numaNode(spec); n != noNUMANode && (n < 0 || n >= numNUMANodes) {
		return nil, linuxerr.EINVAL
	}
	switch spec.Type {
	case linux.BPF_MAP_TYPE_HASH, linux.BPF_MAP_TYPE_PERCPU_HASH:
		return newHash(spec, env)
	case linux.BPF_MAP_TYPE_ARRAY, linux.BPF_MAP_TYPE_PERCPU_ARRAY:
		return newArray(spec, env)
	case linux.BPF_MAP_TYPE_DEVMAP_HASH:
		return newDevmapHash(spec, env)
	case linux.BPF_MAP_TYPE_RINGBUF:
		return newRingbuf(spec, env)
	}
	return nil, linuxerr.EINVAL
}
