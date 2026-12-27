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

package linux

// eBPF map constants, from include/uapi/linux/bpf.h at Linux a79543c1.

// BPFMapType is enum bpf_map_type.
type BPFMapType uint32

// Map types.
const (
	BPF_MAP_TYPE_UNSPEC BPFMapType = iota
	BPF_MAP_TYPE_HASH
	BPF_MAP_TYPE_ARRAY
	BPF_MAP_TYPE_PROG_ARRAY
	BPF_MAP_TYPE_PERF_EVENT_ARRAY
	BPF_MAP_TYPE_PERCPU_HASH
	BPF_MAP_TYPE_PERCPU_ARRAY
	BPF_MAP_TYPE_STACK_TRACE
	BPF_MAP_TYPE_CGROUP_ARRAY
	BPF_MAP_TYPE_LRU_HASH
	BPF_MAP_TYPE_LRU_PERCPU_HASH
	BPF_MAP_TYPE_LPM_TRIE
	BPF_MAP_TYPE_ARRAY_OF_MAPS
	BPF_MAP_TYPE_HASH_OF_MAPS
	BPF_MAP_TYPE_DEVMAP
	BPF_MAP_TYPE_SOCKMAP
	BPF_MAP_TYPE_CPUMAP
	BPF_MAP_TYPE_XSKMAP
	BPF_MAP_TYPE_SOCKHASH
	BPF_MAP_TYPE_CGROUP_STORAGE
	BPF_MAP_TYPE_REUSEPORT_SOCKARRAY
	BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE
	BPF_MAP_TYPE_QUEUE
	BPF_MAP_TYPE_STACK
	BPF_MAP_TYPE_SK_STORAGE
	BPF_MAP_TYPE_DEVMAP_HASH
	BPF_MAP_TYPE_STRUCT_OPS
	BPF_MAP_TYPE_RINGBUF
	BPF_MAP_TYPE_INODE_STORAGE
	BPF_MAP_TYPE_TASK_STORAGE
	BPF_MAP_TYPE_BLOOM_FILTER
	BPF_MAP_TYPE_USER_RINGBUF
	BPF_MAP_TYPE_CGRP_STORAGE
	BPF_MAP_TYPE_ARENA
	BPF_MAP_TYPE_INSN_ARRAY
	BPF_MAP_TYPE_RHASH
)

// Flags for BPF_MAP_UPDATE_ELEM (and bpf_map_update_elem from programs).
const (
	BPF_ANY        = 0
	BPF_NOEXIST    = 1
	BPF_EXIST      = 2
	BPF_F_LOCK     = 4
	BPF_F_CPU      = 8
	BPF_F_ALL_CPUS = 16
)

// Flags for BPF_MAP_CREATE (map_flags) and BPF_OBJ_GET (file_flags).
const (
	BPF_F_NO_PREALLOC      = 1 << 0
	BPF_F_NO_COMMON_LRU    = 1 << 1
	BPF_F_NUMA_NODE        = 1 << 2
	BPF_F_RDONLY           = 1 << 3
	BPF_F_WRONLY           = 1 << 4
	BPF_F_STACK_BUILD_ID   = 1 << 5
	BPF_F_ZERO_SEED        = 1 << 6
	BPF_F_RDONLY_PROG      = 1 << 7
	BPF_F_WRONLY_PROG      = 1 << 8
	BPF_F_CLONE            = 1 << 9
	BPF_F_MMAPABLE         = 1 << 10
	BPF_F_PRESERVE_ELEMS   = 1 << 11
	BPF_F_INNER_MAP        = 1 << 12
	BPF_F_PATH_FD          = 1 << 14
	BPF_F_VTYPE_BTF_OBJ_FD = 1 << 15
)

// Ring buffer record header bits and size.
const (
	BPF_RINGBUF_BUSY_BIT    = 1 << 31
	BPF_RINGBUF_DISCARD_BIT = 1 << 30
	BPF_RINGBUF_HDR_SZ      = 8
)

// Flags for bpf_ringbuf_submit/discard/output.
const (
	BPF_RB_NO_WAKEUP    = 1 << 0
	BPF_RB_FORCE_WAKEUP = 1 << 1
)
