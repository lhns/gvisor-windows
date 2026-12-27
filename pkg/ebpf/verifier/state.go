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

package verifier

// The verifier state: struct bpf_reg_state, bpf_stack_state, bpf_func_state
// and bpf_verifier_state of include/linux/bpf_verifier.h at Linux a79543c1,
// enum bpf_reg_type and enum bpf_type_flag of include/linux/bpf.h, and
// reg_type_str of kernel/bpf/log.c.
//
// Differences from the C structs, all because a79543c1 has no such field or
// the port has no use for it:
//   - There is no `off` and no `ref_obj_id` any more: a pointer's variable
//     offset is the scalar embedded in its register, and references are in
//     verifierState.refs (struct bpf_reference_state).
//   - The C union of the type-specific fields is separate fields here; they
//     are compared and cleared together, as the union's `raw` is.
//   - Only one frame is used (bpf-to-bpf calls are out of scope), but the
//     frame array and curframe are kept so that code taken from the source
//     reads the same.
//   - Fields that belong to equations, pads, diagnostics, dynptrs, iterators,
//     locks and BTF are not present. The loop stack is (loopStackEntry).

import (
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
)

// regType is enum bpf_reg_type with the bpf_type_flag bits above BPF_BASE_TYPE_BITS.
type regType uint32

const (
	notInit regType = iota
	scalarValue
	ptrToCtx
	constPtrToMap
	ptrToMapValue
	ptrToMapKey
	ptrToStack
	ptrToPacketMeta
	ptrToPacket
	ptrToPacketEnd
	ptrToFlowKeys
	ptrToSocket
	ptrToSockCommon
	ptrToTCPSock
	ptrToTPBuffer
	ptrToXDPSock
	ptrToBTFID
	ptrToMem
	ptrToArena
	ptrToBuf
	ptrToFunc
	ptrToInsn
	constPtrToDynptr
	regTypeMax
)

const (
	baseTypeBits = 8
	baseTypeMask = 1<<baseTypeBits - 1

	// The flags of enum bpf_type_flag that a register type can have here.
	ptrMaybeNull regType = 1 << (0 + baseTypeBits)
	memRdonly    regType = 1 << (1 + baseTypeBits)
	memRingbuf   regType = 1 << (2 + baseTypeBits)
	memUser      regType = 1 << (3 + baseTypeBits)
	memPercpu    regType = 1 << (4 + baseTypeBits)
	ptrUntrusted regType = 1 << (6 + baseTypeBits)
)

// baseType is base_type.
func baseType(t regType) regType { return t & baseTypeMask }

// typeFlag is type_flag.
func typeFlag(t regType) regType { return t &^ baseTypeMask }

func typeMayBeNull(t regType) bool { return t&ptrMaybeNull != 0 }

// typeIsPktPointer is type_is_pkt_pointer.
func typeIsPktPointer(t regType) bool {
	t = baseType(t)
	return t == ptrToPacket || t == ptrToPacketMeta
}

var regTypeNames = [...]string{
	notInit:          "?",
	scalarValue:      "scalar",
	ptrToCtx:         "ctx",
	constPtrToMap:    "map_ptr",
	ptrToMapValue:    "map_value",
	ptrToStack:       "fp",
	ptrToPacket:      "pkt",
	ptrToPacketMeta:  "pkt_meta",
	ptrToPacketEnd:   "pkt_end",
	ptrToFlowKeys:    "flow_keys",
	ptrToSocket:      "sock",
	ptrToSockCommon:  "sock_common",
	ptrToTCPSock:     "tcp_sock",
	ptrToTPBuffer:    "tp_buffer",
	ptrToXDPSock:     "xdp_sock",
	ptrToBTFID:       "ptr_",
	ptrToMem:         "mem",
	ptrToArena:       "arena",
	ptrToBuf:         "buf",
	ptrToFunc:        "func",
	ptrToInsn:        "insn",
	ptrToMapKey:      "map_key",
	constPtrToDynptr: "dynptr_ptr",
}

// regTypeStr is reg_type_str.
func regTypeStr(t regType) string {
	postfix := ""
	if t&ptrMaybeNull != 0 {
		postfix = "_or_null"
		if baseType(t) == ptrToBTFID {
			postfix = "or_null_"
		}
	}
	prefix := ""
	for _, f := range []struct {
		flag regType
		name string
	}{
		{memRdonly, "rdonly_"}, {memRingbuf, "ringbuf_"}, {memUser, "user_"},
		{memPercpu, "percpu_"}, {ptrUntrusted, "untrusted_"},
	} {
		if t&f.flag != 0 {
			prefix += f.name
		}
	}
	return prefix + regTypeNames[baseType(t)] + postfix
}

// regState is struct bpf_reg_state. The scalar is the value of a scalar
// register and the variable offset of a pointer.
type regState struct {
	typ regType
	id  uint32

	// The type-specific union: only the member of the register's type is
	// set, the others are zero (mark_reg_known clears all of them).
	rng       int32 // PTR_TO_PACKET: range
	pktMinLen int32 // PTR_TO_PACKET: pkt_min_len
	frameno   uint8 // PTR_TO_STACK
	mapPtr    maps.Map
	memSize   uint32 // PTR_TO_MEM

	parentID uint32
	mapUID   uint32

	scalar
}

// clearUnion is the memset of reg->raw in __mark_reg_known.
func (r *regState) clearUnion() {
	r.rng, r.pktMinLen, r.frameno, r.mapPtr, r.memSize = 0, 0, 0, nil, 0
}

// regObjectEqual is reg_object_equal: everything before the scalar.
func regObjectEqual(a, b *regState) bool {
	return a.typ == b.typ && a.id == b.id && a.rng == b.rng && a.pktMinLen == b.pktMinLen &&
		a.frameno == b.frameno && a.mapPtr == b.mapPtr && a.memSize == b.memSize &&
		a.parentID == b.parentID && a.mapUID == b.mapUID
}

// regFixedPartEqual is reg_fixed_part_equal: the type and the union.
func regFixedPartEqual(a, b *regState) bool {
	return a.typ == b.typ && a.rng == b.rng && a.pktMinLen == b.pktMinLen &&
		a.frameno == b.frameno && a.mapPtr == b.mapPtr && a.memSize == b.memSize
}

// regValueEqual is reg_value_equal: all but the ids.
func regValueEqual(a, b *regState) bool {
	return regFixedPartEqual(a, b) && scalarEqual(&a.scalar, &b.scalar)
}

// regIsEmpty is reg_is_empty.
func regIsEmpty(r *regState) bool { return scalarIsEmpty(&r.scalar) }

// markRegKnown is __mark_reg_known (it leaves the type alone).
func markRegKnown(r *regState, imm uint64) {
	r.clearUnion()
	r.id, r.parentID, r.mapUID = 0, 0, 0
	scalarSetConst(&r.scalar, imm)
}

// markRegKnownZero is __mark_reg_known_zero.
func markRegKnownZero(r *regState) { markRegKnown(r, 0) }

// markRegConstZero is __mark_reg_const_zero.
func markRegConstZero(r *regState) {
	markRegKnown(r, 0)
	r.typ = scalarValue
}

// markRegUnknown is bpf_mark_reg_unknown.
func markRegUnknown(r *regState) {
	*r = regState{typ: scalarValue}
	scalarSetUnknown(&r.scalar)
}

// markRegNotInit is bpf_mark_reg_not_init.
func markRegNotInit(r *regState) {
	markRegUnknown(r)
	r.typ = notInit
}

// registerIsNull is bpf_register_is_null.
func registerIsNull(r *regState) bool {
	return r.typ == scalarValue && r.varOff.EqualsConst(0)
}

// The kinds of stack slot byte, enum bpf_stack_slot_type.
const (
	stackInvalid uint8 = iota
	stackSpill
	stackMisc
	stackZero
	stackDynptr
	stackIter
	stackIrqFlag
	stackPoison
)

const regSize = 8 // BPF_REG_SIZE

// stackState is struct bpf_stack_state: 8 bytes of stack.
type stackState struct {
	spilled  regState
	slotType [regSize]uint8
}

func (s *stackState) isSpilledReg() bool { return s.slotType[regSize-1] == stackSpill }

func (s *stackState) isSpilledScalarReg() bool {
	return s.isSpilledReg() && s.spilled.typ == scalarValue
}

// spillSize is bpf_spill_size.
func (s *stackState) spillSize() int {
	n := 0
	for i := regSize - 1; i >= 0 && s.slotType[i] == stackSpill; i-- {
		n++
	}
	return n
}

// slotIsHeld is bpf_slot_is_held.
func (s *stackState) slotIsHeld() bool {
	t := s.slotType[regSize-1]
	return t == stackDynptr || t == stackIter || t == stackIrqFlag
}

// refState is struct bpf_reference_state, as far as the helper calls of
// chunk 3 need it (ringbuf reservations): a pointer reference.
type refState struct {
	id       int
	insnIdx  int
	parentID int
}

// funcState is struct bpf_func_state (one frame).
type funcState struct {
	regs [ebpf.NumRegs]regState

	// callsite is BPF_MAIN_FUNC (-1) for the main program.
	callsite  int
	frameno   uint32
	subprogno uint32

	callbackDepth uint32
	insnsSubtotal uint32

	// stack[i] describes [fp-8*(i+1), fp-8*i). allocated_stack is 8*len.
	stack []stackState

	// loopStack is loop_stack: the loops the frame is in, outermost first.
	loopStack []loopStackEntry
}

// loopStackEntry is struct loop_stack_entry. The fields of the
// path-sensitive run (header_state, iv_jump_idx, iv_prev, trips_left) are
// stage 4's.
type loopStackEntry struct {
	loop *loop
	// trip is how many times the state came back to the header. A join has
	// the larger number.
	trip uint32
	// entryID names the state that entered the loop; what comes back to the
	// header is for that state.
	entryID uint32
	heldCnt uint32 // when the state entered the loop
	peeled  bool   // in a peeled trip, not in the leftover
	// tripIndex is an xreg: how many times the program came back to the
	// header.
	tripIndex   scalar
	tripWidened bool // it was moved to a threshold, or it does not grow
	// exitThreshold is the trip index at which a jump that the state passed
	// leaves the loop.
	exitThreshold uint64

	// The path-sensitive run (failing_path_trip): the state in which the path
	// started an earlier trip (shared by the paths that continue), the jump
	// that tests the iv, its value in the last trip, and the trips left.
	headerState *headerState
	ivJumpIdx   uint32
	ivPrev      uint64
	tripsLeft   uint64
}

// headerState is struct bpf_header_state. It is never changed once saved.
type headerState struct{ st *verifierState }

// tripIsSaved is bpf_trip_is_saved: the states of trip 0, 1, 2, 4, 8, ... are
// saved; a compare with them finds any period.
func (e *loopStackEntry) tripIsSaved() bool { return e.trip&(e.trip-1) == 0 }

// topLoop is bpf_top_loop: the innermost loop of the frame, or nil.
func (f *funcState) topLoop() *loopStackEntry {
	if len(f.loopStack) == 0 {
		return nil
	}
	return &f.loopStack[len(f.loopStack)-1]
}

// stackNrSlots is bpf_stack_nr_slots.
func (f *funcState) stackNrSlots() int { return len(f.stack) }

// verifierState is struct bpf_verifier_state.
type verifierState struct {
	frame    []*funcState
	curframe uint32

	// refs are the acquired references (ringbuf records).
	refs []refState

	insnIdx     int
	lastInsnIdx int

	speculative bool
	// suspectLoops: the loops (suspect_bit) whose precision can prove the insns
	// that fail in this state.
	suspectLoops uint64
	// infeasible: an xreg has no value, the program does not get here.
	infeasible bool

	// equations are the equations of the state (equation.go).
	equations bpfEquations

	// bytes is what the flow charged for the state (bpf_charge_state).
	bytes uint64
}

func (s *verifierState) curFunc() *funcState { return s.frame[s.curframe] }

func (s *verifierState) regs() *[ebpf.NumRegs]regState { return &s.curFunc().regs }

// copyFuncState is copy_func_state.
func copyFuncState(f *funcState) *funcState {
	n := *f
	n.stack = append([]stackState(nil), f.stack...)
	n.loopStack = append([]loopStackEntry(nil), f.loopStack...)
	return &n
}

// copyVerifierState is bpf_copy_verifier_state: a deep copy.
func copyVerifierState(s *verifierState) *verifierState {
	n := *s
	n.bytes = 0
	copyEquations(&n.equations, &s.equations)
	n.refs = append([]refState(nil), s.refs...)
	n.frame = make([]*funcState, len(s.frame))
	for i, f := range s.frame {
		n.frame[i] = copyFuncState(f)
	}
	return &n
}

// initRegState is init_reg_state.
func initRegState(f *funcState) {
	for i := range f.regs {
		markRegNotInit(&f.regs[i])
	}
	// Frame pointer.
	fp := &f.regs[ebpf.RegFP]
	fp.typ = ptrToStack
	markRegKnownZero(fp)
	fp.frameno = uint8(f.frameno)
}

// initFuncState is init_func_state.
func initFuncState(f *funcState, callsite int, frameno, subprogno uint32) {
	f.callsite = callsite
	f.frameno = frameno
	f.subprogno = subprogno
	initRegState(f)
}
