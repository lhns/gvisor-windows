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

// Join of verifier states: kernel/bpf/join.c at Linux a79543c1.
//
// Only the joins of a loop-free CFG are ported: leftover_loop is always nil,
// so join_range does not widen (the thresholds of loops.c are stage 3).
// Stubs: join_pkt and join_plain_mem are chunk 2's (a packet pointer joins
// to an unreadable register, plain memory is not joined); the equation and
// pad hooks of bpf_states_join are stage 4's.

import "gvisor.dev/gvisor/pkg/ebpf"

type joiner struct {
	e *env
}

// joinRange is join_range for leftover_loop == NULL.
func (j *joiner) joinRange(dst, src *regState) {
	old := *dst
	if scalarEqual(&dst.scalar, &src.scalar) {
		return
	}
	scalarUnion(&dst.scalar, &src.scalar)
	if !scalarSubsumesReg(dst, &old) || !scalarSubsumesReg(dst, src) {
		scalarSetUnknown(&dst.scalar)
	}
}

// joinPlainMem is join_plain_mem: chunk 2 (bpf_plain_mem_size).
func (j *joiner) joinPlainMem(dst, src *regState) bool { return false }

// joinReg is join_reg.
func (j *joiner) joinReg(dst, src *regState) {
	fromUnproven := dst.fromUnproven || (src != nil && src.fromUnproven)
	switch {
	case src == nil || dst.typ == notInit ||
		!(j.e.sameTypeAndObject(dst, src) || j.joinPlainMem(dst, src)):
		markRegNotInit(dst)
	case typeIsPktPointer(dst.typ):
		// join_pkt: chunk 2.
		markRegNotInit(dst)
	case baseType(dst.typ) != ptrToArena: // its offset is not tracked
		j.joinRange(dst, src)
	}
	dst.fromUnproven = fromUnproven
}

// joinByte is join_byte: what a byte of a slot is if the number in the slot
// is not known.
func joinByte(s *stackState, i int) uint8 {
	if s.slotType[i] != stackSpill {
		return s.slotType[i]
	}
	if registerIsNull(&s.spilled) {
		return stackZero
	}
	return stackMisc
}

func byteIsSet(t uint8) bool { return t != stackInvalid && t != stackPoison }

// joinSlot is join_slot.
func (j *joiner) joinSlot(dst, src *stackState) {
	ptrType := stackSpill
	// It is in the join_key.
	if dst.slotIsHeld() {
		return
	}
	if dst.slotType == src.slotType {
		if dst.isSpilledReg() {
			j.joinReg(&dst.spilled, &src.spilled)
		}
		return
	}
	ptr := (dst.isSpilledReg() && !dst.isSpilledScalarReg()) ||
		(src.isSpilledReg() && !src.isSpilledScalarReg())
	// A byte that is possibly not written is not read, not even into an
	// unreadable register.
	for i := 0; i < regSize && !j.e.allowUninitStack; i++ {
		if !byteIsSet(dst.slotType[i]) || !byteIsSet(src.slotType[i]) {
			ptrType = stackInvalid
		}
	}
	for i := 0; i < regSize; i++ {
		x := joinByte(dst, i)
		y := joinByte(src, i)
		switch {
		case ptr:
			dst.slotType[i] = ptrType
		case !byteIsSet(x) || x == y:
			dst.slotType[i] = x
		case !byteIsSet(y):
			dst.slotType[i] = stackInvalid
		default:
			dst.slotType[i] = stackMisc
		}
	}
	markRegNotInit(&dst.spilled)
}

// joinFunc is join_func.
func (j *joiner) joinFunc(dst, src *funcState, liveRegs uint16) {
	var invalidSlot stackState
	for i := 0; i < ebpf.RegFP; i++ {
		if liveRegs&(1<<i) != 0 {
			j.joinReg(&dst.regs[i], &src.regs[i])
		} else {
			markRegNotInit(&dst.regs[i])
		}
	}
	// Slots that only src has are unreadable.
	for i := range dst.stack {
		s := &invalidSlot
		if i < len(src.stack) {
			s = &src.stack[i]
		}
		j.joinSlot(&dst.stack[i], s)
	}
	if src.callbackDepth < dst.callbackDepth {
		dst.callbackDepth = src.callbackDepth
	}
}

// statesJoin is bpf_states_join: make dst describe all that dst or src
// describe. They have the same join_key. Both are speculative, or neither.
func (e *env) statesJoin(dst, src *verifierState) error {
	j := &joiner{e: e}
	e.addCost(uint64(xregCount(dst)), costXreg)
	for fr := uint32(0); fr <= dst.curframe; fr++ {
		j.joinFunc(dst.frame[fr], src.frame[fr], e.frameLiveRegs(dst, fr))
	}
	return e.renumberIDs(dst)
}
