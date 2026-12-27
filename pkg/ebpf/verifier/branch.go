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

// Pointers in conditional jumps: kernel/bpf/verifier.c at Linux a79543c1
// (is_pkt_ptr_branch_taken, is_branch_taken for pointers,
// find_good_pkt_pointers, mark_pkt_end, try_match_pkt_pointers,
// mark_ptr_or_null_reg(s), mark_ptr_not_null_reg).

import (
	"gvisor.dev/gvisor/pkg/ebpf"
)

// bpfSignedOpcode is bpf_signed_opcode.
func bpfSignedOpcode(op uint8) uint8 {
	if op == ebpf.OpJLT || op == ebpf.OpJLE {
		return op + ebpf.OpJSLT - ebpf.OpJLT
	}
	if op == ebpf.OpJGT || op == ebpf.OpJGE {
		return op + ebpf.OpJSGT - ebpf.OpJGT
	}
	return op
}

// isPktPtrBranchTaken is is_pkt_ptr_branch_taken.
func isPktPtrBranchTaken(dst, src *regState, opcode uint8) int {
	var pkt *regState
	switch {
	case src.typ == ptrToPacketEnd:
		pkt = dst
	case dst.typ == ptrToPacketEnd:
		pkt = src
		opcode = bpfFlipOpcode(opcode)
	default:
		return -1
	}
	if pkt.rng >= 0 {
		return -1
	}
	switch opcode {
	case ebpf.OpJLE, ebpf.OpJGT:
		// pkt <= pkt_end, pkt > pkt_end
		if pkt.rng == beyondPktEnd {
			// pkt has at least one extra byte beyond pkt_end.
			return b2i(opcode == ebpf.OpJGT)
		}
	case ebpf.OpJLT, ebpf.OpJGE:
		// pkt < pkt_end, pkt >= pkt_end
		if pkt.rng == beyondPktEnd || pkt.rng == atPktEnd {
			return b2i(opcode == ebpf.OpJGE)
		}
	}
	return -1
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// isBranchTaken is is_branch_taken: the direction of "if (r1 op r2) goto".
// same: r1 and r2 are the same register. b gets the refined scalar parts.
func (e *env) isBranchTaken(r1, r2 *regState, opcode uint8, isJmp32, same bool, b *branchRegs) int {
	if regIsPktPointerAny(r1) && regIsPktPointerAny(r2) && !isJmp32 {
		return isPktPtrBranchTaken(r1, r2, opcode)
	}
	// Two pointers to one object have the order of their offsets.
	if r1.typ != scalarValue && !isJmp32 && opcode != ebpf.OpJSET && e.bypassSpecV1 &&
		r1.typ&ptrUntrusted == 0 && sameMemoryOrigin(r1, r2, same) {
		// An object can be at a low address, but not in the first page.
		lo := int64(-4096)
		if opcode == ebpf.OpJEQ || opcode == ebpf.OpJNE {
			lo = -maxVarOff
		}
		lim := cnum64FromSRange(lo, maxVarOff)
		if !cnum64IsSubset(lim, r1.r64) || !cnum64IsSubset(lim, r2.r64) {
			return -1
		}
		return scalarBranchTakenInto(&r1.scalar, &r2.scalar, bpfSignedOpcode(opcode), false, same, b)
	}
	if r1.typ != scalarValue || r2.typ != scalarValue {
		// The low 32 bits of a valid pointer may well be zero, hence
		// nothing below applies to a 32-bit comparison.
		if isJmp32 {
			return -1
		}
		// Arrange that r2 is a scalar, and r1 is a pointer.
		if !(r2.typ == scalarValue && scalarIsConst(&r2.scalar, false)) {
			opcode = bpfFlipOpcode(opcode)
			r1, r2 = r2, r1
		}
		// And ensure that r2 is a constant.
		if !(r2.typ == scalarValue && scalarIsConst(&r2.scalar, false)) {
			return -1
		}
		if !regNotNull(r1) {
			return -1
		}
		// If the pointer is valid tests against zero will fail, so we can
		// use this to direct the branch.
		if scalarConstValue(&r2.scalar, false) != 0 {
			return -1
		}
		switch opcode {
		case ebpf.OpJEQ:
			return 0
		case ebpf.OpJNE:
			return 1
		}
		return -1
	}
	return scalarBranchTakenInto(&r1.scalar, &r2.scalar, opcode, isJmp32, same, b)
}

// findGoodPktPointers is find_good_pkt_pointers: the pointers with the id of
// dst have a checked range now.
func findGoodPktPointers(st *verifierState, dst *regState, typ regType, rangeRightOpen bool) {
	if dst.r64.umax() == 0 && rangeRightOpen {
		// This doesn't give us any range.
		return
	}
	if dst.r64.umax() > maxPacketOff {
		// Risk of overflow: ptr + (1<<63) may be less than pkt_end, but
		// that's because it's also less than pkt.
		return
	}
	newRange := int32(dst.r64.umax())
	if rangeRightOpen {
		newRange++
	}
	id := dst.id
	forEachReg(st, func(r *regState) {
		if r.typ == typ && r.id == id {
			// Keep the maximum range already checked.
			r.rng = max(r.rng, newRange)
		}
	})
}

// markPktEnd is mark_pkt_end.
func markPktEnd(st *verifierState, regn uint8, rangeOpen bool) {
	r := &st.regs()[regn]
	if r.typ != ptrToPacket {
		// PTR_TO_PACKET_META is not supported yet.
		return
	}
	// The reg is pkt > pkt_end or pkt >= pkt_end: how far beyond pkt_end it
	// goes is unknown, at least one byte if range_open.
	if rangeOpen {
		r.rng = beyondPktEnd
	} else {
		r.rng = atPktEnd
	}
}

// tryMatchPktPointers is try_match_pkt_pointers.
func tryMatchPktPointers(in uint8, isX bool, dstNo, srcNo uint8, dst, src *regState, this, other *verifierState) bool {
	if !isX || in&7 == ebpf.ClassJMP32 {
		return false
	}
	// The two forms of each comparison: the packet pointer is dst (or the
	// metadata pointer against the data pointer), or src.
	pktIsDst := (dst.typ == ptrToPacket && src.typ == ptrToPacketEnd) ||
		(dst.typ == ptrToPacketMeta && regIsInitPktPointer(src, ptrToPacket))
	pktIsSrc := (dst.typ == ptrToPacketEnd && src.typ == ptrToPacket) ||
		(regIsInitPktPointer(dst, ptrToPacket) && src.typ == ptrToPacketMeta)
	if !pktIsDst && !pktIsSrc {
		return false
	}
	switch in & 0xf0 {
	case ebpf.OpJGT:
		if pktIsDst {
			findGoodPktPointers(this, dst, dst.typ, false)
			markPktEnd(other, dstNo, true)
		} else {
			findGoodPktPointers(other, src, src.typ, true)
			markPktEnd(this, srcNo, false)
		}
	case ebpf.OpJLT:
		if pktIsDst {
			findGoodPktPointers(other, dst, dst.typ, true)
			markPktEnd(this, dstNo, false)
		} else {
			findGoodPktPointers(this, src, src.typ, false)
			markPktEnd(other, srcNo, true)
		}
	case ebpf.OpJGE:
		if pktIsDst {
			findGoodPktPointers(this, dst, dst.typ, true)
			markPktEnd(other, dstNo, false)
		} else {
			findGoodPktPointers(other, src, src.typ, false)
			markPktEnd(this, srcNo, true)
		}
	case ebpf.OpJLE:
		if pktIsDst {
			findGoodPktPointers(other, dst, dst.typ, false)
			markPktEnd(this, dstNo, true)
		} else {
			findGoodPktPointers(this, src, src.typ, true)
			markPktEnd(other, srcNo, false)
		}
	default:
		return false
	}
	return true
}

// markPtrOrNullReg is mark_ptr_or_null_reg.
func markPtrOrNullReg(r *regState, id uint32, isNull bool) {
	if !typeMayBeNull(r.typ) || r.id != id {
		return
	}
	// The old offset is known zero, because pointer arithmetic is not
	// allowed on pointers that might be NULL.
	if !r.varOff.EqualsConst(0) {
		return
	}
	if isNull {
		// The id is not needed from here on: reset it, so that states have
		// a chance to be equal.
		markRegKnownZero(r)
		r.typ = scalarValue
		return
	}
	// The id is kept for object relationship tracking.
	r.typ &^= ptrMaybeNull
}

// markPtrOrNullRegs is mark_ptr_or_null_regs: every register with the id of
// regs[regno] is NULL or not, and so is the reference of the id.
func markPtrOrNullRegs(st *verifierState, regno uint8, isNull bool) {
	id := st.regs()[regno].id
	if isNull && findReferenceState(st, id) {
		// regs[regno] is in the " == NULL" branch. No one could have freed
		// the reference state before doing the NULL check.
		releaseReferenceNomark(st, id)
	}
	forEachReg(st, func(r *regState) { markPtrOrNullReg(r, id, isNull) })
}
