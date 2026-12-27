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

package ebpf

// The decoded program: the contract between the verifier (pkg/ebpf/verifier)
// and the interpreter (interp.go, ADR 0079 milestone 2).
//
// Opcode encoding from include/uapi/linux/bpf_common.h and
// include/uapi/linux/bpf.h at Linux a79543c1.
//
// Instruction set in scope: classes LD (IMM DW only; ABS and IND for
// SOCKET_FILTER-like types), LDX, ST, STX (MEM; ATOMIC with BPF_ADD only),
// ALU, ALU64, JMP, JMP32. JMP32 is not in the census, but it is part of the
// v3 ISA that every supported kernel version accepts and that the ported
// verifier selftests use, and costs nothing beyond ALU32's u32/s32 bounds.
// Rejected with EINVAL as unknown opcodes: cpu v4 (MEMSX, MOVSX, SDIV/SMOD,
// BSWAP, JA with 32-bit offset), JCOND (may_goto), atomic fetch/xchg/cmpxchg,
// load-acquire/store-release (the census objects use none: their 18 ELF
// objects, 4.19 variants included, have only BPF_ADD atomics, u32 and u64,
// and no ALU32/JMP32 either); and pseudo calls (bpf-to-bpf) and kfunc calls,
// as ADR 0079 "Left out" says.

import (
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf/ctx"
	"gvisor.dev/gvisor/pkg/ebpf/helpers"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
)

// Instruction classes, sizes, modes, operations and sources.
const (
	ClassLD    = 0x00
	ClassLDX   = 0x01
	ClassST    = 0x02
	ClassSTX   = 0x03
	ClassALU   = 0x04
	ClassJMP   = 0x05
	ClassJMP32 = 0x06
	ClassALU64 = 0x07

	SizeW  = 0x00
	SizeH  = 0x08
	SizeB  = 0x10
	SizeDW = 0x18

	ModeIMM    = 0x00
	ModeABS    = 0x20
	ModeIND    = 0x40
	ModeMEM    = 0x60
	ModeMEMSX  = 0x80
	ModeATOMIC = 0xc0

	OpADD  = 0x00
	OpSUB  = 0x10
	OpMUL  = 0x20
	OpDIV  = 0x30
	OpOR   = 0x40
	OpAND  = 0x50
	OpLSH  = 0x60
	OpRSH  = 0x70
	OpNEG  = 0x80
	OpMOD  = 0x90
	OpXOR  = 0xa0
	OpMOV  = 0xb0
	OpARSH = 0xc0
	OpEND  = 0xd0

	OpJA   = 0x00
	OpJEQ  = 0x10
	OpJGT  = 0x20
	OpJGE  = 0x30
	OpJSET = 0x40
	OpJNE  = 0x50
	OpJSGT = 0x60
	OpJSGE = 0x70
	OpCALL = 0x80
	OpEXIT = 0x90
	OpJLT  = 0xa0
	OpJLE  = 0xb0
	OpJSLT = 0xc0
	OpJSLE = 0xd0

	SrcK = 0x00
	SrcX = 0x08

	// BPF_END source bit: to little or big endian.
	EndToLE = 0x00
	EndToBE = 0x08

	// LD_IMM64 src_reg values (BPF_PSEUDO_*).
	PseudoMapFD       = 1
	PseudoMapValue    = 2
	PseudoBTFID       = 3
	PseudoFunc        = 4
	PseudoMapIdx      = 5
	PseudoMapIdxValue = 6

	// CALL src_reg values.
	PseudoCall      = 1
	PseudoKfuncCall = 2

	// Registers: R0 return value, R1-R5 arguments, R6-R9 callee saved, R10
	// the read-only frame pointer.
	NumRegs = 11
	RegFP   = 10

	// StackSize is MAX_BPF_STACK: no JIT in the Sentry; bpf_prog_stack_limit()
	// gives MAX_BPF_STACK.
	StackSize = 512
)

// Insn is one decoded instruction slot. Code.Insns[i] is raw slot i, so jump
// offsets and the indices in verifier logs are Linux's. The second slot of an
// LD_IMM64 is kept as an Insn with Pad set; it is never executed (the first
// slot advances past it).
type Insn struct {
	Op  uint8 // the raw opcode byte
	Dst uint8 // 0..10
	Src uint8 // 0..10, or a BPF_PSEUDO_* value
	Off int16
	Imm int32

	// Imm64 is the full immediate of LD_IMM64 (Imm | next.Imm<<32).
	Imm64 uint64

	// Pad marks the second slot of LD_IMM64.
	Pad bool

	// Aux is what the verifier decided about this instruction.
	Aux Aux
}

// Aux replaces the instruction rewrites Linux does at load
// (convert_ctx_access, map fd to map pointer, helper inlining): the verifier
// records its decision and the interpreter acts on it. The interpreter still
// checks every access against the run-time tag of the base register: Aux
// only says which accessor or map to use, never that an access is safe.
type Aux struct {
	// Seen is set for instructions the verifier reached. Executing an unseen
	// instruction is a defect (the run aborts).
	Seen bool

	// MapIdx is 1 + the index into Code.Maps for LD_IMM64 with
	// PseudoMapFD/PseudoMapValue (0: not a map load). For PseudoMapValue
	// the value offset is in the second slot's Imm, as Linux encodes it.
	MapIdx uint16

	// CtxField is the context field (ctx.FieldID, 1-based; 0: none) a
	// memory instruction whose base register is the context accesses,
	// and CtxShift the byte offset of a narrow load within that field
	// (convert_ctx_access's narrow-load handling).
	CtxField uint16
	CtxShift uint8

	// CtxKind is what a load of CtxField yields (ctx.Field.Result):
	// Scalar, or Packet/PacketEnd/PacketMeta for data, data_end and
	// data_meta. The interpreter has no ctx table, so the verifier
	// records it here.
	CtxKind ctx.Kind

	// Helper is the prototype the verifier resolved for a CALL
	// (helpers.Lookup by id, program type and attach type), so the
	// interpreter runs exactly what was verified.
	Helper *helpers.Proto
}

// Code is a verified program in executable form. Immutable once built. The
// map references are owned by the Sentry's program object (see
// verifier.Request.MapByFD), not by Code.
type Code struct {
	Type           linux.BPFProgramType
	ExpectedAttach linux.BPFAttachType

	Insns []Insn

	// Maps are the maps the program's LD_IMM64s name, deduplicated, in
	// order of first appearance.
	Maps []maps.Map

	// StackDepth is the deepest stack byte the verifier saw used (the
	// interpreter still zeroes and bounds the full 512-byte stack).
	StackDepth uint32

	// DirectPacketAccess is set when the program reads data/data_end; only
	// then does the hook make the packet's linear head contiguous.
	// PacketWrite is set when it may write through a packet pointer.
	DirectPacketAccess bool
	PacketWrite        bool

	// UsesOptval is set for CGROUP_SOCKOPT programs that access
	// optval/optval_end: only then is the option buffer copied in.
	UsesOptval bool

	// defectLogged makes the interpreter warn once per program.
	defectLogged atomic.Bool
}
