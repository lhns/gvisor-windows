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

// Pointer helpers of kernel/bpf/verifier.c, include/linux/bpf_verifier.h and
// kernel/bpf/states.c at Linux a79543c1: bpf_new_id, offset_is_far,
// bpf_blur_far_offset, pkt_min_len and friends, bpf_trim_pkt_range,
// reg_not_null, bpf_same_memory_origin, bpf_plain_mem_size,
// bpf_renumber_ids, the packet pairs of check_pkt_ids and join_pkt_id.

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
)

const (
	maxPacketOff = 0xffff  // MAX_PACKET_OFF
	maxVarOff    = 1 << 29 // BPF_MAX_VAR_OFF
	atPktEnd     = -1      // AT_PKT_END
	beyondPktEnd = -2      // BEYOND_PKT_END
	// env->stack_limit: no JIT in the Sentry; bpf_prog_stack_limit() gives MAX_BPF_STACK.
	stackLimit = ebpf.StackSize
)

// newID is bpf_new_id.
func (e *env) newID() uint32 {
	e.idGen += 4
	return e.idGen - 3
}

func isPointerRegtype(t regType) bool { return t != scalarValue && t != notInit }

func regIsPktPointerAny(r *regState) bool {
	return typeIsPktPointer(r.typ) || r.typ == ptrToPacketEnd
}

// regIsInitPktPointer is reg_is_init_pkt_pointer.
func regIsInitPktPointer(r *regState, which regType) bool {
	return r.typ == which && r.id == 0 && r.varOff.EqualsConst(0)
}

// offsetIsFar is offset_is_far.
func offsetIsFar(r *regState) bool {
	return r.r64.smin() <= -maxVarOff || r.r64.smax() >= maxVarOff
}

// pktMinLen is pkt_min_len.
func pktMinLen(r *regState) int32 {
	if r.r64.size != 0 {
		return r.pktMinLen
	}
	return max(r.rng, r.pktMinLen)
}

// pktHasBytesLeft is pkt_has_bytes_left.
func pktHasBytesLeft(r *regState) bool {
	return r.rng >= 0 && r.r64.smin() >= -maxPacketOff && r.r64.smax() <= maxPacketOff
}

// pktBytesLeft is pkt_bytes_left.
func pktBytesLeft(r *regState) int64 { return int64(r.rng) - r.r64.smax() }

// trimPktRange is bpf_trim_pkt_range.
func trimPktRange(r *regState, smax int64) {
	lost := uint64(smax) - uint64(r.r64.smax())
	if !typeIsPktPointer(r.typ) || r.rng < 0 {
		return
	}
	if lost < uint64(r.rng) {
		r.rng -= int32(lost)
	} else {
		r.rng = 0
	}
	if int64(r.pktMinLen) > r.r64.smax() {
		r.rng = max(r.rng, r.pktMinLen)
	}
}

// blurFarOffset is bpf_blur_far_offset.
func (e *env) blurFarOffset(r *regState) {
	smin, smax := r.r64.smin(), r.r64.smax()
	// An id and a range need an offset that does not wrap around.
	if typeIsPktPointer(r.typ) && offsetIsFar(r) {
		r.id = e.newID()
		r.rng = 0
	}
	if r.typ == scalarValue || (smin < maxVarOff && smax > -maxVarOff) {
		return
	}
	scalarSetUnknown(&r.scalar)
	r.r64 = cnum64FromSRange(min(smin, maxVarOff-1), max(smax, 1-maxVarOff))
	scalarBoundsSync(&r.scalar)
}

// regNotNull is reg_not_null (no BTF pointers exist here).
func regNotNull(r *regState) bool {
	if typeMayBeNull(r.typ) || offsetIsFar(r) {
		return false
	}
	switch baseType(r.typ) {
	case ptrToSocket, ptrToTCPSock, ptrToXDPSock, ptrToBuf, ptrToMapValue, ptrToMapKey,
		ptrToSockCommon, constPtrToMap:
		return true
	case ptrToMem:
		return r.typ&ptrUntrusted == 0
	}
	return false
}

// mapHasOneValue is bpf_map_has_one_value.
func mapHasOneValue(m maps.Map) bool {
	s := m.Spec()
	return s.Type == linux.BPF_MAP_TYPE_ARRAY && s.MaxEntries == 1 && m.Flags()&linux.BPF_F_INNER_MAP == 0
}

// sameMemoryOrigin is bpf_same_memory_origin. same: a and b are one
// register.
func sameMemoryOrigin(a, b *regState, same bool) bool {
	if same {
		return true
	}
	if a.typ != b.typ || typeMayBeNull(a.typ) {
		return false
	}
	switch baseType(a.typ) {
	case ptrToStack:
		return a.frameno == b.frameno
	case ptrToMapValue:
		if a.mapPtr != b.mapPtr || a.mapUID != b.mapUID {
			return false
		}
		if a.id != 0 && a.id == b.id {
			return true
		}
		return mapHasOneValue(a.mapPtr)
	case ptrToMem, ptrToBuf:
		return a.id != 0 && a.id == b.id
	}
	return false
}

// idIsXreg is bpf_id_is_xreg.
func idIsXreg(id uint32) bool { return id&2 != 0 }

// plainMemSize is bpf_plain_mem_size: the size of the object if reg points
// to plain memory, else 0.
func (e *env) plainMemSize(r *regState) uint32 {
	if !e.bypassSpecV1 || r.parentID != 0 || !idIsXreg(r.id) {
		return 0
	}
	switch r.typ &^ ptrMaybeNull {
	case ptrToMem:
		return r.memSize
	case ptrToMapValue:
		m := r.mapPtr
		if mapHasOneValue(m) || m.Flags()&(linux.BPF_F_RDONLY_PROG|linux.BPF_F_WRONLY_PROG) != 0 {
			return 0
		}
		return m.Spec().ValueSize
	}
	return 0
}

// pktPair is struct bpf_pkt_pair: packet pointers with id old are those
// with id cur moved by delta. typ and id are for a join.
type pktPair struct {
	old, cur uint32
	delta    uint64
	typ      regType
	id       uint32
}

// forEachReg is bpf_for_each_reg_in_vstate: the registers of every frame and
// the registers spilled to their stacks.
func forEachReg(st *verifierState, f func(r *regState)) {
	for fr := uint32(0); fr <= st.curframe; fr++ {
		fs := st.frame[fr]
		for i := range fs.regs {
			f(&fs.regs[i])
		}
		for i := range fs.stack {
			if fs.stack[i].isSpilledReg() {
				f(&fs.stack[i].spilled)
			}
		}
	}
}

// findReferenceState is find_reference_state.
func findReferenceState(st *verifierState, id uint32) bool {
	for _, r := range st.refs {
		if uint32(r.id) == id {
			return true
		}
	}
	return false
}

// releaseReferenceNomark is __release_reference_nomark.
func releaseReferenceNomark(st *verifierState, id uint32) bool {
	for i, r := range st.refs {
		if uint32(r.id) == id {
			st.refs = append(st.refs[:i], st.refs[i+1:]...)
			return true
		}
	}
	return false
}

// Ids are named after the first register that has them, see
// bpf_renumber_ids. The low bits tell where an id comes from.
func refID(i int) uint32     { return uint32(i+1) << 2 } // BPF_REF_ID
func xregID(i uint32) uint32 { return i<<2 | 2 }         // BPF_XREG_ID

// xregsPerFrame is the xreg number space of one frame: registers, stack
// slots and the stack arguments of the source (BPF_ID_MAP_SIZE /
// MAX_CALL_FRAMES + 1). Only the names matter, and only frame 0 exists.
const xregsPerFrame = ebpf.NumRegs + stackLimit/regSize + 8 + 1

type idPair struct{ old, cur uint32 }

func (e *env) renumberID(m *[]idPair, id *uint32, newID uint32) {
	if *id == 0 {
		return
	}
	i := 0
	for i < len(*m) && (*m)[i].old != *id {
		i++
	}
	e.addCost(uint64(2*i), costScan)
	if i == len(*m) {
		*m = append(*m, idPair{*id, newID})
	}
	*id = (*m)[i].cur
}

func (e *env) renumberRegIDs(m *[]idPair, r *regState, xreg uint32) {
	e.renumberID(m, &r.id, xregID(3*xreg))
	e.renumberID(m, &r.parentID, xregID(3*xreg+1))
	e.renumberID(m, &r.mapUID, xregID(3*xreg+2))
}

// renumberIDs is bpf_renumber_ids: an id stands for the set of registers
// that have it, named after the first one, so that states with the same
// sets have the same ids. What is held goes first (the references; dynptrs,
// iterators and irq flags do not exist here).
func (e *env) renumberIDs(st *verifierState) error {
	var m []idPair
	for i := range st.refs {
		r := &st.refs[i]
		id, parent := uint32(r.id), uint32(r.parentID)
		e.renumberID(&m, &id, refID(2*i))
		e.renumberID(&m, &parent, refID(2*i+1))
		r.id, r.parentID = int(id), int(parent)
	}
	for fr := uint32(0); fr <= st.curframe; fr++ {
		f := st.frame[fr]
		xreg := fr*xregsPerFrame + ebpf.NumRegs
		for i := range f.stack {
			if f.stack[i].isSpilledReg() {
				e.renumberRegIDs(&m, &f.stack[i].spilled, xreg+1+uint32(i))
			}
		}
		for i := range f.regs {
			e.renumberRegIDs(&m, &f.regs[i], xreg-ebpf.NumRegs+uint32(i))
		}
	}
	return nil
}
