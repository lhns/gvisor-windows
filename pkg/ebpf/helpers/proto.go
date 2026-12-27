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
// Follows kernel/bpf/helpers.c, kernel/bpf/ringbuf.c, net/core/filter.c and
// kernel/trace/bpf_trace.c (the *_proto definitions and the
// *_func_proto(prog type) selectors) at Linux v7.0.
package helpers

import (
	"gvisor.dev/gvisor/pkg/ebpf/ctx"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
)

// ArgType is enum bpf_arg_type with its flag bits, limited to what the census
// helpers' prototypes use (taken from their *_proto definitions). The verifier
// implements check_func_arg for each.
type ArgType uint8

// Argument types (kernel names in comments).
const (
	ArgUnused                 ArgType = iota // ARG_UNUSED
	ArgConstMapPtr                           // ARG_CONST_MAP_PTR
	ArgPtrToMapKey                           // ARG_PTR_TO_MAP_KEY
	ArgPtrToMapValue                         // ARG_PTR_TO_MAP_VALUE
	ArgPtrToMemRdonly                        // ARG_PTR_TO_MEM | MEM_RDONLY
	ArgPtrToMemRdonlyOrNull                  // ARG_PTR_TO_MEM | PTR_MAYBE_NULL | MEM_RDONLY
	ArgPtrToUninitMem                        // ARG_PTR_TO_UNINIT_MEM
	ArgConstSize                             // ARG_CONST_SIZE
	ArgConstSizeOrZero                       // ARG_CONST_SIZE_OR_ZERO
	ArgPtrToCtx                              // ARG_PTR_TO_CTX
	ArgAnything                              // ARG_ANYTHING
	ArgPtrToRingbufMemRelease                // ARG_PTR_TO_RINGBUF_MEM | OBJ_RELEASE
	ArgConstAllocSizeOrZero                  // ARG_CONST_ALLOC_SIZE_OR_ZERO
)

// RetType is the helper's return type as the verifier models it.
type RetType uint8

// Return types.
const (
	RetInteger               RetType = iota // RET_INTEGER
	RetVoid                                 // RET_VOID
	RetPtrToMapValueOrNull                  // RET_PTR_TO_MAP_VALUE_OR_NULL
	RetPtrToRingbufMemOrNull                // RET_PTR_TO_RINGBUF_MEM_OR_NULL (acquires a reference)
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
// defect that aborts the run, never an access outside a region. Memory
// arguments are copied, never aliased, because a ringbuf record is
// safecopy memory that may wrap (keys and values are at most a few hundred
// bytes; a copy costs less than the bounds logic of an alias).
type Env interface {
	// Read copies len(buf) bytes from the memory a pointer argument
	// addresses; Write copies buf into it (out-params). Both check the
	// region's bounds and permission and return false on a violation.
	Read(v Value, buf []byte) bool
	Write(v Value, buf []byte) bool

	// Map returns the map a MapPtr argument names.
	Map(v Value) (maps.Map, bool)

	// Ctx returns the run's context. Helpers type-assert the interface the
	// hooks of their program type implement (socket uid and cookie, the
	// packet for skb_load_bytes_relative).
	Ctx() ctx.Context

	// CPU returns the virtual-CPU slot of the run (per-CPU maps,
	// bpf_get_smp_processor_id).
	CPU() int

	// MapValue returns a pointer to a map value a helper found in m
	// (map_lookup_elem): a new MapValue region over mem, which the map keeps
	// 8-byte aligned and valid while held. The region gets the access
	// permissions of m (BPF_F_RDONLY_PROG, BPF_F_WRONLY_PROG), not those of
	// whatever the program passed in R1.
	MapValue(m maps.Map, mem []byte) Value

	// Scratch returns an n-byte buffer for Read and Write, valid until the
	// helper returns, so that a helper does not allocate per call. Buffers
	// of one call do not overlap. The contents are undefined.
	Scratch(n int) []byte

	// Reserved returns a pointer to a new ringbuf reservation
	// (ringbuf_reserve); Record finds the reservation a pointer argument
	// points to, and Release ends it (submit): later accesses through any
	// copy of the pointer fail.
	Reserved(rb maps.Ringbuf, rec maps.RingbufRecord) Value
	Record(v Value) (maps.Ringbuf, maps.RingbufRecord, bool)
	Release(v Value) bool
}

// Proto is one helper prototype (struct bpf_func_proto). A helper id can
// have several (bpf_get_socket_cookie has one per context type); which one a
// program gets depends on its type, as the kernel's *_func_proto selectors
// decide.
type Proto struct {
	ID   int32  // BPF_FUNC_* id
	Name string // the kernel proto's name, e.g. "bpf_get_socket_cookie_sock_addr_proto"

	Ret  RetType
	Args [5]ArgType

	GPLOnly bool

	// PktAccess is .pkt_access: memory arguments may be packet pointers.
	PktAccess bool

	// ChangesPktData is bpf_helper_changes_pkt_data: the verifier
	// invalidates packet pointers after the call.
	ChangesPktData bool

	// Run is the body. nil for helpers that only load (tc/XDP/tracepoint
	// only, ADR 0079 "Not attached"): a call aborts the run as a defect.
	// ok false is a run-time check failure (defect).
	Run func(env Env, args [5]Value) (ret Value, ok bool)
}
