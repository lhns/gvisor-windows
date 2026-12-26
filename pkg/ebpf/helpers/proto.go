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

// Package helpers holds the eBPF helper functions of ADR 0079: one table
// entry per helper with the prototype the verifier checks calls against
// (struct bpf_func_proto) and the body the interpreter runs. Only the 23
// helpers of the census are present; a call to any other id is rejected by
// the verifier with EINVAL ("unknown func"), as an unknown helper is on
// Linux. Helper ids and names come from include/uapi/linux/bpf.h
// (___BPF_FUNC_MAPPER), the set from the census report.
//
// Follows kernel/bpf/helpers.c, net/core/filter.c and
// kernel/trace/bpf_trace.c (the *_proto definitions and the
// *_func_proto(prog type) selectors) at Linux a79543c1.
package helpers

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf/ctx"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
)

// ArgType is enum bpf_arg_type, limited to what the census helpers use.
// The verifier implements check_func_arg for each.
type ArgType uint8

// Argument types (names as include/linux/bpf.h).
const (
	ArgUnused ArgType = iota
	ArgConstMapPtr
	ArgPtrToMapKey
	ArgPtrToMapValue
	ArgPtrToMem       // readable memory of the size in the next argument
	ArgPtrToMemRdonly // ARG_PTR_TO_MEM | MEM_RDONLY
	ArgPtrToUninitMem // ARG_PTR_TO_MEM | MEM_UNINIT | MEM_WRITE
	ArgMemSize        // ARG_CONST_SIZE
	ArgMemSizeOrZero  // ARG_CONST_SIZE_OR_ZERO
	ArgPtrToCtx
	ArgAnything
	ArgPtrToRingbufMem // ARG_PTR_TO_RINGBUF_MEM | OBJ_RELEASE
	ArgConstAllocSizeOrZero
	ArgPtrToSockCommon // and the BTF_ID_SOCK_COMMON variant, as the census needs
)

// RetType is the helper's return type as the verifier models it.
type RetType uint8

// Return types.
const (
	RetInteger RetType = iota
	RetVoid
	RetPtrToMapValueOrNull // RET_PTR_TO_MAP_VALUE | PTR_MAYBE_NULL
	RetPtrToRingbufOrNull  // RET_PTR_TO_MEM | MEM_RINGBUF | PTR_MAYBE_NULL, acquires a reference
)

// Value is a register as the interpreter passes it to a helper: the raw
// 64-bit value and its run-time kind (for pointers, Val is the offset in
// region Region).
type Value struct {
	Val    uint64
	Kind   ctx.Kind
	Region uint16
}

// Env is the interpreter's side of a helper call. Helpers re-check their
// arguments at run time through it (ADR 0079 "Safety"): a mismatch is a
// defect that aborts the run, never a memory access outside a region.
type Env interface {
	// Bytes returns the size bytes a pointer argument addresses, checked
	// against its region's bounds and permission (write for out-params).
	Bytes(v Value, size uint64, write bool) ([]byte, bool)

	// Map returns the map a MapPtr argument names.
	Map(v Value) (maps.Map, bool)

	// Ctx returns the run's context (helpers type-assert the interface
	// their program type's hooks implement, e.g. socket uid and cookie).
	Ctx() ctx.Context

	// CPU returns the virtual-CPU slot of the run (per-CPU maps,
	// bpf_get_smp_processor_id).
	CPU() int

	// MapValue returns a pointer to a map value a helper found
	// (map_lookup_elem): a new MapValue region over mem.
	MapValue(mem []byte) Value

	// Reserved returns a pointer to a new ringbuf reservation
	// (ringbuf_reserve); Record finds the reservation a RingbufRecord
	// argument points to, and Release ends it (submit, discard): later
	// accesses through any copy of the pointer fail.
	Reserved(rb maps.Ringbuf, rec maps.RingbufRecord) Value
	Record(v Value) (maps.Ringbuf, maps.RingbufRecord, bool)
	Release(v Value) bool
}

// Proto is one helper.
type Proto struct {
	ID   int32 // BPF_FUNC_* id
	Name string

	Ret  RetType
	Args [5]ArgType

	GPLOnly bool

	// ChangesPktData is bpf_helper_changes_pkt_data: the verifier
	// invalidates packet pointers after the call.
	ChangesPktData bool

	// Allowed is the *_func_proto selector: whether a program of this type
	// (and expected attach type) may call it.
	Allowed func(t linux.BPFProgramType, attach linux.BPFAttachType) bool

	// Run is the body. nil for helpers that only load (tc/XDP/tracepoint
	// only, ADR 0079 "Not attached"): a call aborts the run as a defect.
	// ok false is a run-time check failure (defect).
	Run func(env Env, args [5]Value) (ret Value, ok bool)
}
