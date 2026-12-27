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

// State comparison: kernel/bpf/states.c at Linux a79543c1 (bpf_state_subsumes,
// bpf_same_join_key, bpf_same_type_and_object, bpf_clean_verifier_state).
//
// Stubs (stage 4 supplies the real thing, ADR 0080):
//   - liveness (bpf_frame_live_regs, bpf_stack_slot_alive/filled): every
//     register and stack byte is live. That only makes a state carry more
//     than the source's cleaned state, so fewer states are subsumed or
//     joined cleanly; it cannot accept a program the source rejects.
//   - bpf_equations_subsume: true (the state has no equations).

import "gvisor.dev/gvisor/pkg/ebpf"

// scalarSubsumesReg is bpf_scalar_subsumes.
func scalarSubsumesReg(old, cur *regState) bool { return scalarSubsumes(&old.scalar, &cur.scalar) }

// sameTypeAndObject is bpf_same_type_and_object: values of one type and
// object differ only in a number.
func (e *env) sameTypeAndObject(a, b *regState) bool {
	if a.typ != b.typ {
		return false
	}
	if a.typ == scalarValue || a.typ == notInit || typeIsPktPointer(a.typ) ||
		baseType(a.typ) == ptrToArena {
		return true
	}
	if !regObjectEqual(a, b) {
		return false
	}
	// Only what an insn can make: see check_stack_access_for_ptr_arithmetic().
	if regHasRange(a) && (a.typ != ptrToStack || e.bypassSpecV1) {
		return true
	}
	return scalarEqual(&a.scalar, &b.scalar)
}

// regHasRange is bpf_reg_has_range.
func regHasRange(r *regState) bool {
	switch baseType(r.typ) {
	case scalarValue, ptrToMapKey, ptrToMapValue, ptrToStack, ptrToPacket, ptrToPacketMeta,
		ptrToMem, ptrToBuf, ptrToTPBuffer, ptrToBTFID, ptrToInsn:
		return !typeMayBeNull(r.typ)
	}
	return false
}

// plainMemSubsumes is plain_mem_subsumes.
func (e *env) plainMemSubsumes(old, cur *regState) bool {
	size := e.plainMemSize(old)
	return size != 0 && size <= e.plainMemSize(cur) && old.id == cur.id &&
		old.typ == ptrToMem|typeFlag(cur.typ)
}

// checkPktIDs is check_pkt_ids: packet pointers that share an id in the old
// state share one in the new state, as far apart.
func (e *env) checkPktIDs(rold, rcur *regState) bool {
	pair := pktPair{old: rold.id, cur: rcur.id, delta: rcur.r64.base - rold.r64.base}
	if rold.id == 0 {
		return rcur.id == 0
	}
	e.addCost(uint64(len(e.pktPairs)), costScan)
	for _, p := range e.pktPairs {
		if p.old == pair.old {
			return p.cur == pair.cur && p.delta == pair.delta
		}
	}
	e.pktPairs = append(e.pktPairs, pair)
	return true
}

// pktRangeSafe is pkt_range_safe: the bytes that are checked for rold are
// checked for rcur. This matters even if the range is below the offset: the
// program can move the pointer back.
func pktRangeSafe(rold, rcur *regState) bool {
	if pktMinLen(rold) > pktMinLen(rcur) {
		return false
	}
	// The range tells no more than pkt_min_len().
	if rold.rng == 0 || rold.rng == pktMinLen(rold) {
		return true
	}
	// AT_PKT_END or BEYOND_PKT_END.
	if rold.rng < 0 || rcur.rng < 0 {
		return rold.rng == rcur.rng
	}
	if pktHasBytesLeft(rold) && pktHasBytesLeft(rcur) {
		return pktBytesLeft(rold) <= pktBytesLeft(rcur)
	}
	return rold.rng <= rcur.rng && rold.r64.base == rcur.r64.base && rold.r64.size == rcur.r64.size
}

// regsafe is regsafe: rold safe implies rcur safe.
func (e *env) regsafe(rold, rcur *regState) bool {
	e.addCost(1, costXreg)
	if rold.typ == notInit {
		// Nothing can be done with it.
		return true
	}
	if rcur == nil || !(e.sameTypeAndObject(rold, rcur) || e.plainMemSubsumes(rold, rcur)) {
		return false
	}
	// The offset is not tracked.
	if baseType(rold.typ) == ptrToArena {
		return true
	}
	if typeIsPktPointer(rold.typ) && (!pktRangeSafe(rold, rcur) || !e.checkPktIDs(rold, rcur)) {
		return false
	}
	// New val must satisfy old val knowledge.
	return scalarSubsumesReg(rold, rcur)
}

// unboundReg is unbound_reg: a scalar of which nothing is known.
var unboundReg = func() regState {
	var r regState
	markRegUnknown(&r)
	return r
}()

func isSpilledScalarAfter(s *stackState, im int) bool {
	return s.slotType[im] == stackSpill && s.spilled.typ == scalarValue
}

func (e *env) isStackMiscAfter(s *stackState, im int) bool {
	for i := im; i < regSize; i++ {
		t := s.slotType[i]
		if t == stackMisc || ((t == stackInvalid || t == stackPoison) && e.allowUninitStack) {
			continue
		}
		return false
	}
	return true
}

func (e *env) scalarRegForStack(s *stackState, im int) *regState {
	if isSpilledScalarAfter(s, im) {
		return &s.spilled
	}
	if e.isStackMiscAfter(s, im) {
		return &unboundReg
	}
	return nil
}

// stackNarrowAccessOK is bpf_stack_narrow_access_ok (little endian).
func stackNarrowAccessOK(off, fillSize, spillSize int) bool { return off%regSize == 0 }

// stacksafe is stacksafe.
func (e *env) stacksafe(old, cur *funcState) bool {
	// Walk the slots of the old stack and ignore any additional slots in the
	// current stack, since the old state can't use them.
	for i := 0; i < len(old.stack)*regSize; i++ {
		im := i % regSize
		e.addCost(1, costScan)
		spi := i / regSize
		oldSlot := &old.stack[spi]
		oldType := oldSlot.slotType[im]
		var curSlot *stackState
		if i < len(cur.stack)*regSize {
			curSlot = &cur.stack[spi]
		}

		if oldType == stackInvalid || oldType == stackPoison {
			continue
		}
		// It can be filled into a register that is unreadable.
		if oldType == stackSpill && oldSlot.spilled.typ == notInit &&
			(e.allowUninitStack ||
				(curSlot != nil && curSlot.slotType[im] != stackInvalid &&
					curSlot.slotType[im] != stackPoison)) {
			continue
		}
		if e.allowUninitStack && oldType == stackMisc {
			continue
		}
		// Old stack has more populated slots than current stack.
		if curSlot == nil {
			return false
		}
		// The old spill is the first bytes of a wider spill.
		if oldType == stackSpill && curSlot.isSpilledReg() &&
			!stackNarrowAccessOK(0, oldSlot.spillSize(), curSlot.spillSize()) {
			return false
		}
		// 64 and 32-bit scalar spills vs MISC/INVALID slots and vice versa.
		// Load from MISC/INVALID slots produces unbound scalar. Construct a
		// fake register for such stack and call regsafe().
		if im == 0 || im == 4 {
			oldReg := e.scalarRegForStack(oldSlot, im)
			curReg := e.scalarRegForStack(curSlot, im)
			if oldReg != nil && curReg != nil {
				if !e.regsafe(oldReg, curReg) {
					return false
				}
				if im == 0 {
					i += regSize - 1
				} else {
					i += 3
				}
				continue
			}
		}
		// If old state was safe with misc data in the stack it will be safe
		// with zero-initialized stack. The opposite is not true.
		if oldType == stackMisc &&
			(curSlot.slotType[im] == stackZero || isSpilledScalarAfter(curSlot, im)) {
			continue
		}
		if oldType == stackZero && isSpilledScalarAfter(curSlot, im) &&
			registerIsNull(&curSlot.spilled) {
			continue
		}
		if oldType != curSlot.slotType[im] {
			// Ex: old state has STACK_SPILL in this stack slot, but current
			// has STACK_MISC -> this verifier states are not equivalent.
			return false
		}
		if im != regSize-1 {
			continue
		}
		// Both old and cur are having same slot_type.
		switch oldType {
		case stackSpill:
			// When old and current stack slot are both storing spilled
			// registers, check that stored pointers types are the same as
			// well.
			if !e.regsafe(&oldSlot.spilled, &curSlot.spilled) {
				return false
			}
		case stackDynptr, stackIter, stackIrqFlag:
			if !regObjectEqual(&oldSlot.spilled, &curSlot.spilled) {
				return false
			}
		case stackMisc, stackZero, stackInvalid, stackPoison:
			continue
		default:
			// Unhandled slot types are not equal.
			return false
		}
	}
	return true
}

// tripIndexSafe is trip_index_safe. May_goto or an iterator stops a loop, so
// its trip index can start again from a smaller number, never from a larger
// one: see bpf_equations_next_trip().
func tripIndexSafe(old, cur *loopStackEntry) bool {
	if old.peeled || scalarSubsumes(&old.tripIndex, &cur.tripIndex) {
		return true
	}
	// rt_bounded is false for every loop here.
	if !old.loop.thisPass.needsGuard {
		return false
	}
	umin := old.tripIndex.r64.umin()
	var first scalar
	scalarSetConst(&first, umin)
	return umin <= cur.tripIndex.r64.umin() && scalarSubsumes(&old.tripIndex, &first)
}

// loopStackSafe is loop_stack_safe.
func loopStackSafe(old, cur *funcState) bool {
	for i := range old.loopStack {
		if !tripIndexSafe(&old.loopStack[i], &cur.loopStack[i]) {
			return false
		}
	}
	return true
}

// funcStatesEqual is func_states_equal. The stack-argument and no_stack_arg
// parts of the source have nothing to compare here.
func (e *env) funcStatesEqual(old, cur *funcState, liveRegs uint16) bool {
	if old.callbackDepth > cur.callbackDepth || !loopStackSafe(old, cur) {
		return false
	}
	for i := 0; i < ebpf.RegFP; i++ {
		if liveRegs&(1<<i) != 0 && !e.regsafe(&old.regs[i], &cur.regs[i]) {
			return false
		}
	}
	return e.stacksafe(old, cur)
}

// stateSubsumes is bpf_state_subsumes: old describes all that cur describes.
// They have the same join_key.
func (e *env) stateSubsumes(old, cur *verifierState) bool {
	e.pktPairs = e.pktPairs[:0]
	// Verification state from speculative execution simulation must never
	// stand for a non-speculative execution one.
	if old.speculative && !cur.speculative {
		return false
	}
	for i := uint32(0); i <= old.curframe; i++ {
		if !e.funcStatesEqual(old.frame[i], cur.frame[i], e.frameLiveRegs(old, i)) {
			return false
		}
	}
	return e.equationsSubsume(old, cur)
}

// sameJoinKey is bpf_same_join_key: states have a join only if what is held
// (references, locks, dynptrs, iterators, irq flags), the call chain and the
// peeled trip agree. Without calls that is the references, the loop stack
// (the loops, and the trip of a peeled one) and the held stack slots.
func sameJoinKey(a, b *verifierState) bool {
	if len(a.refs) != len(b.refs) || a.curframe != b.curframe {
		return false
	}
	for i := range a.refs {
		if a.refs[i].id != b.refs[i].id || a.refs[i].parentID != b.refs[i].parentID {
			return false
		}
	}
	held := func(f *funcState, i int) *stackState {
		if i < len(f.stack) && f.stack[i].slotIsHeld() {
			return &f.stack[i]
		}
		return nil
	}
	for fr := uint32(0); fr <= a.curframe; fr++ {
		fa, fb := a.frame[fr], b.frame[fr]
		if fa.callsite != fb.callsite || fa.frameno != fb.frameno || fa.subprogno != fb.subprogno ||
			len(fa.loopStack) != len(fb.loopStack) {
			return false
		}
		for i := range fa.loopStack {
			ea, eb := &fa.loopStack[i], &fb.loopStack[i]
			if ea.loop != eb.loop || ea.peeled != eb.peeled || (ea.peeled && ea.trip != eb.trip) {
				return false
			}
		}
		n := len(fa.stack)
		if len(fb.stack) > n {
			n = len(fb.stack)
		}
		for i := 0; i < n; i++ {
			sa, sb := held(fa, i), held(fb, i)
			if (sa == nil) != (sb == nil) ||
				(sa != nil && (sa.slotType[0] != sb.slotType[0] ||
					!regObjectEqual(&sa.spilled, &sb.spilled))) {
				return false
			}
		}
	}
	return true
}

// cleanVerifierState is bpf_clean_verifier_state: dead registers and stack
// halves are cleared (stackmasks.go), and the ids are renamed.
func (e *env) cleanVerifierState(st *verifierState) error {
	e.addCost(uint64(xregCount(st)), costXreg)
	for i := uint32(0); i <= st.curframe; i++ {
		e.cleanFuncState(st, st.frame[i], e.frameLiveRegs(st, i))
	}
	e.equationsClean(st)
	return e.renumberIDs(st)
}

// cleanFuncState is __clean_func_state for the one frame: a dead register or
// stack byte is cleared, to make the comparison of states simpler.
func (e *env) cleanFuncState(st *verifierState, f *funcState, liveRegs uint16) {
	for i := 0; i < ebpf.RegFP; i++ {
		if liveRegs&(1<<i) == 0 {
			markRegNotInit(&f.regs[i])
		}
	}
	// Clean the dead 4-byte halves of each slot on their own: half 2*i is
	// slotType[0..3], closer to FP, half 2*i+1 is slotType[4..7].
	for i := range f.stack {
		loLive := e.stackSlotAlive(st, 2*i)
		hiLive := e.stackSlotAlive(st, 2*i+1)
		slot := &f.stack[i]
		// Nothing ahead gets the pointer back into a register: what reads the slot
		// sees unknown bytes, whatever the pointer is.
		if e.allowPtrLeaks && slot.isSpilledReg() && slot.spilled.typ != scalarValue &&
			!e.stackSlotFilled(st, 2*i) && !e.stackSlotFilled(st, 2*i+1) {
			markRegNotInit(&slot.spilled)
			for j := range slot.slotType {
				slot.slotType[j] = stackMisc
			}
		}
		if hiLive && loLive {
			continue
		}
		start, end := 0, regSize
		if loLive {
			start = regSize / 2
		}
		if hiLive {
			end = regSize / 2
		}
		// special slots stay: overwrites and double-creates look at their type
		switch slot.slotType[7] {
		case stackDynptr, stackIter, stackIrqFlag:
			continue
		}
		// When the half closer to FP is dead, what remains of a 64-bit spill looks like
		// a 32-bit spill (little endian: stackNarrowAccessOK is true for offset 0).
		if !hiLive {
			spill := &slot.spilled
			if loLive && slot.slotType[7] == stackSpill {
				// pointer spills need their metadata: a partial fill is rejected
				if spill.typ != scalarValue {
					continue
				}
				// keep what is known about the low half
				if registerIsNull(spill) {
					continue
				}
				for j := 0; j < 4; j++ {
					if slot.slotType[j] == stackSpill {
						slot.slotType[j] = stackMisc
					}
				}
			}
			markRegNotInit(spill)
		}
		for j := start; j < end; j++ {
			slot.slotType[j] = stackPoison
		}
	}
}

// xregCount is bpf_xreg_cnt (the cost of a state): registers and stack slots.
func xregCount(st *verifierState) int {
	n := 0
	for i := uint32(0); i <= st.curframe; i++ {
		n += ebpf.NumRegs + len(st.frame[i].stack)
	}
	return n
}
