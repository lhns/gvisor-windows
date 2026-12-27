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

// Package ctx holds, per program type, the context: which offsets of the
// uapi context struct a program may access (the verifier's
// *_is_valid_access) and how the interpreter reads or writes each field at
// run time (an accessor id that the hook's Context implements). One table
// serves both sides, so they cannot disagree about a field.
//
// It also defines Kind, the region a register points to, shared by the
// verifier's results, the helpers and the interpreter.
//
// Follows net/core/filter.c (*_is_valid_access, *_convert_ctx_access) and
// kernel/trace/bpf_trace.c (kprobe/tracepoint contexts) at Linux v7.0.
// Field offsets and sizes come from the uapi structs (census layouts.txt and
// include/uapi/linux/bpf.h), never from memory.
package ctx

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
)

// Kind is what a register holds at run time: a scalar, or a pointer into
// one of the interpreter's regions. A pointer's value is its offset in the
// region. The interpreter keeps a Kind (plus a region index) beside each
// register and each 8-byte stack slot.
type Kind uint8

// Kinds. The verifier's bpf_reg_type maps onto these; the verifier itself
// tracks the finer types (OR_NULL, ranges, ids).
const (
	Scalar Kind = iota
	Stack
	CtxPtr
	Packet    // data .. data_end
	PacketEnd // data_end itself: comparable with Packet, not dereferencable
	PacketMeta
	MapValue
	MapPtr        // CONST_PTR_TO_MAP: only passed to helpers
	RingbufRecord // a reservation from bpf_ringbuf_reserve

	// SockCommon is PTR_TO_SOCK_COMMON (__sk_buff.sk, possibly NULL) and
	// Socket is PTR_TO_SOCKET (bpf_sock_addr.sk, bpf_sockopt.sk). Both
	// point at the context's one socket: a load through them goes to
	// SockContext.LoadSock with a Sock* field id (SockAccess). There is no
	// region; the pointer value is 0 or 1 (the verifier already rejects
	// arithmetic on socket pointers).
	SockCommon
	Socket
)

// FieldID names a context field's run-time accessor (1-based; 0 is none).
// Each program type's table defines its own ids.
type FieldID uint16

// Field is one accessible context field.
type Field struct {
	ID   FieldID
	Name string // the uapi member name, for logs

	// Off and Size are the member's offset and size in the uapi struct.
	Off, Size uint32

	// Read and Write say how a program of this type may access it.
	// NarrowRead allows loads smaller than Size at any aligned offset
	// inside it (bpf_ctx_narrow_access_ok).
	Read, Write, NarrowRead bool

	// Result is what a load yields: Scalar, or a pointer kind (Packet,
	// PacketEnd, PacketMeta, SockCommon, Socket). A sockopt context's
	// optval and optval_end are Packet and PacketEnd, as in Linux: the
	// packet region of that context is the option buffer.
	Result Kind

	// MaybeNull is set when the pointer a load yields may be NULL
	// (__sk_buff.sk: PTR_TO_SOCK_COMMON_OR_NULL).
	MaybeNull bool

	// Wide marks a field that spans two adjacent 4-byte fields (the
	// 8-byte accesses of bpf_sock_addr.user_ip6/msg_src_ip6 and
	// __sk_buff.cb); the 4-byte fields are listed too. Load and Store of
	// a wide field handle all 8 bytes (little-endian: the lower-offset
	// word in the low half).
	Wide bool
}

// Table is a program type's context.
type Table struct {
	Type linux.BPFProgramType

	// Size is the uapi struct size: an access at or beyond it is EACCES.
	Size uint32

	Fields []Field

	// ValidAccess decides an access as the type's *_is_valid_access does,
	// given the expected attach type (some fields depend on it). off is
	// signed as in Linux (a negative offset is invalid). It returns the
	// field, the byte offset of the access inside the field (the narrow
	// load shift; for narrow stores see below), and false with a reason
	// for the log ("invalid bpf_context access off=%d size=%d") when
	// invalid. The Read/Write/NarrowRead flags of Fields describe the
	// widest case only; ValidAccess is the verdict.
	//
	// For the load-only raw-offset contexts (KPROBE pt_regs, TRACEPOINT
	// records) a valid access returns a nil field: the bounds are the
	// whole check, and those types never run (ADR 0079 "Not attached").
	//
	// Every other valid access returns a field that covers it. An access
	// smaller than the field is a narrow load (the interpreter loads the
	// field, shifts by 8*shift and masks to the access size). An access
	// larger than the field happens only for bpf_sock.dst_port (a 4-byte
	// load of the 2-byte field, zero-extended) and for the Wide fields.
	// Narrow stores exist only for __sk_buff.cb (bytes and halves): the
	// interpreter does Load, merges the bytes at shift, Store.
	ValidAccess func(off int32, size uint32, write bool, attach linux.BPFAttachType) (f *Field, shift uint8, reason string, ok bool)
}

// Context is what a hook passes to a run: the program type's context
// object. Load and Store implement the fields of the type's table; the
// interpreter calls them only for the field the verifier recorded in
// Insn.Aux, after checking the base register's tag is CtxPtr.
type Context interface {
	// Load returns field f's value (zero-extended; the interpreter applies
	// narrow-load shift and size). For pointer fields it returns the offset
	// in the region (data: 0; data_end: the linear length).
	Load(f FieldID) uint64

	// Store writes field f (only fields with Write). It may refuse a value
	// as Linux's ctx rewrite would (e.g. sockopt optlen out of range) by
	// returning false, which the hook turns into Linux's error.
	Store(f FieldID, v uint64) bool

	// Packet returns the bytes of the packet region (the linear head) for
	// direct packet access, or nil. The interpreter bounds every access by
	// len(Packet()).
	Packet() []byte
}
