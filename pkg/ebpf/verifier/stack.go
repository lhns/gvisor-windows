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

// Stack accesses: kernel/bpf/verifier.c at Linux a79543c1 (grow_stack_state,
// check_stack_slot_within_bounds, check_stack_access_within_bounds,
// save_register_state, scrub_special_slot, check_stack_write_fixed_off,
// check_stack_write_var_off, mark_reg_stack_read, check_stack_read_fixed_off,
// check_stack_read_var_off, check_stack_read, check_stack_write,
// check_stack_range_initialized).
//
// A privileged load: allow_ptr_leaks, bypass_spec_v1/v4 and
// allow_uninit_stack hold, so the unprivileged-only checks of the source are
// not here. There is one frame, so the frame of a stack pointer is the
// current one.

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// growStackState is grow_stack_state: the stack has at least size bytes.
func (e *env) growStackState(st *funcState, size int) {
	size = (size + regSize - 1) / regSize * regSize
	n := size / regSize
	if len(st.stack) >= n {
		return
	}
	st.stack = append(st.stack, make([]stackState, n-len(st.stack))...)
	if e.stackDepth < size {
		e.stackDepth = size
	}
}

// checkStackAccessWithinBounds is check_stack_access_within_bounds. off
// includes the fixed offset but not the variable part of the register.
func (e *env) checkStackAccessWithinBounds(reg *regState, argno uint8, off, accessSize int, write bool) error {
	st := e.curState.curFunc()
	extra := " read from"
	if write {
		extra = " write to"
	}
	var minOff, maxOff int64
	if reg.varOff.IsConst() {
		minOff = int64(reg.varOff.Value) + int64(off)
		maxOff = minOff + int64(accessSize)
	} else {
		if offsetIsFar(reg) {
			e.log.printf("invalid unbounded variable-offset%s stack R%d\n", extra, argno)
			return linuxerr.EACCES
		}
		minOff = reg.r64.smin() + int64(off)
		maxOff = reg.r64.smax() + int64(off) + int64(accessSize)
	}
	// check_stack_slot_within_bounds: the privileged load may read any
	// byte of the stack (allow_uninit_stack).
	var err error
	if minOff < -stackLimit || minOff > -1 {
		err = linuxerr.EACCES
	}
	if err == nil && maxOff > 0 {
		err = linuxerr.EINVAL // out of stack access into non-negative offsets
	}
	if err == nil && accessSize < 0 {
		err = linuxerr.EFAULT
	}
	if err != nil {
		if reg.varOff.IsConst() {
			e.log.printf("invalid%s stack R%d off=%d size=%d\n", extra, argno, minOff, accessSize)
		} else {
			e.log.printf("invalid variable-offset%s stack R%d var_off=%s off=%d size=%d\n",
				extra, argno, reg.varOff, off, accessSize)
		}
		return err
	}
	// The callers look at each byte.
	e.addCost(uint64(maxOff-minOff), costCopy)
	e.growStackState(st, int(-minOff))
	return nil
}

func markStackSlotMisc(t *uint8) {
	if *t == stackZero || *t == stackInvalid || *t == stackPoison {
		return
	}
	*t = stackMisc
}

func scrubSpilledSlot(t *uint8) {
	if *t != stackInvalid && *t != stackPoison {
		*t = stackMisc
	}
}

// isStackSlotSpecial is is_stack_slot_special.
func (s *stackState) isSpecial() bool {
	switch s.slotType[regSize-1] {
	case stackSpill, stackDynptr, stackIter, stackIrqFlag:
		return true
	}
	return false
}

// saveRegisterState is save_register_state.
func saveRegisterState(st *funcState, spi int, reg *regState, size int) {
	slot := &st.stack[spi]
	slot.spilled = *reg
	i := regSize
	for ; i > regSize-size; i-- {
		slot.slotType[i-1] = stackSpill
	}
	// size < 8 bytes spill
	for ; i > 0; i-- {
		markStackSlotMisc(&slot.slotType[i-1])
	}
}

// scrubSpecialSlot is scrub_special_slot.
func scrubSpecialSlot(st *funcState, spi int) {
	slot := &st.stack[spi]
	// A regular write of data into the stack destroys any spilled ptr.
	slot.spilled.typ = notInit
	if slot.isSpecial() {
		for i := range slot.slotType {
			scrubSpilledSlot(&slot.slotType[i])
		}
	}
}

func isStMem(in *linux.EBPFInstruction) bool {
	return in.Code&7 == ebpf.ClassST && in.Code&0xe0 == ebpf.ModeMEM
}

func roundDownPow2(n int) int {
	r := 1
	for r*2 <= n {
		r *= 2
	}
	return r
}

// checkStackWriteFixedOff is check_stack_write_fixed_off. The caller checked
// that off % size == 0 and -512 <= off < 0.
func (e *env) checkStackWriteFixedOff(st *funcState, off, size, valueRegno int) error {
	slot := -off - 1
	spi := slot / regSize
	ss := &st.stack[spi]
	cur := e.curState.curFunc()
	in := &e.raw[e.insnIdx]
	var reg *regState
	if valueRegno >= 0 {
		reg = &cur.regs[valueRegno]
	}
	switch {
	case reg != nil && off%regSize == 0 && reg.typ == scalarValue:
		saveRegisterState(st, spi, reg, size)
		e.equationsSpill(st, spi, valueRegno)
	case reg == nil && off%regSize == 0 && isStMem(in):
		var tmp regState
		markRegKnown(&tmp, uint64(int64(in.Immediate)))
		tmp.typ = scalarValue
		saveRegisterState(st, spi, &tmp, size)
		e.equationsSpill(st, spi, valueRegno)
	case reg != nil && isPointerRegtype(reg.typ) && size == regSize:
		// A pointer is spilled. (A part of a pointer is a number, which is
		// fine when the program may see values of pointers anyway.)
		saveRegisterState(st, spi, reg, size)
		e.equationsSpill(st, spi, valueRegno)
	default:
		typ := stackMisc
		keep := 0
		// The bytes before the write still have the low bytes of a number.
		if ss.isSpilledScalarReg() && off%regSize != 0 {
			keep = min(roundDownPow2(off&(regSize-1)), ss.spillSize())
		}
		if keep != 0 && stackNarrowAccessOK(0, keep, ss.spillSize()) {
			for i := 0; i < regSize-keep; i++ {
				if ss.slotType[i] == stackSpill {
					ss.slotType[i] = stackMisc
				}
			}
		} else {
			scrubSpecialSlot(st, spi)
		}
		// When we zero initialize stack slots mark them as such.
		if (reg != nil && registerIsNull(reg)) || (reg == nil && isStMem(in) && in.Immediate == 0) {
			typ = stackZero
		}
		for i := 0; i < size; i++ {
			ss.slotType[(slot-i)%regSize] = typ
		}
	}
	return nil
}

// checkStackWriteVarOff is check_stack_write_var_off: each slot in the
// range is possibly written.
func (e *env) checkStackWriteVarOff(st *funcState, ptr *regState, off, size, valueRegno int) error {
	cur := e.curState.curFunc()
	in := &e.raw[e.insnIdx]
	minOff := int(ptr.r64.smin()) + off
	maxOff := int(ptr.r64.smax()) + off + size
	var value *regState
	if valueRegno >= 0 {
		value = &cur.regs[valueRegno]
	}
	writingZero := (value != nil && registerIsNull(value)) || (value == nil && isStMem(in) && in.Immediate == 0)
	// Variable offset writes destroy any spilled pointers in range.
	for i := minOff; i < maxOff; i++ {
		slot := -i - 1
		spi := slot / regSize
		ss := &st.stack[spi]
		stype := &ss.slotType[slot%regSize]
		// If writing_zero and the slot contains a spill of value 0,
		// maintain the spill type.
		if writingZero && *stype == stackSpill && ss.isSpilledScalarReg() &&
			ss.spilled.varOff.EqualsConst(0) {
			continue
		}
		// Scrub slots if the write goes over spilled pointers.
		scrubSpecialSlot(st, spi)
		newType := stackMisc
		if writingZero && *stype == stackZero {
			newType = stackZero
		}
		// allow_uninit_stack: an invalid slot is initialized by this write
		// as far as the program is concerned.
		*stype = newType
	}
	return nil
}

// markRegStackRead is mark_reg_stack_read: dst gets the type that the bytes
// of the stack in [minOff, maxOff) give it.
func (e *env) markRegStackRead(ptrState *funcState, minOff, maxOff, dstRegno int) {
	cur := e.curState.curFunc()
	zeros := 0
	for i := minOff; i < maxOff; i++ {
		slot := -i - 1
		spi := slot / regSize
		ss := &ptrState.stack[spi]
		t := ss.slotType[slot%regSize]
		if t == stackZero || (t == stackSpill && registerIsNull(&ss.spilled)) {
			zeros++
			continue
		}
		break
	}
	if zeros == maxOff-minOff {
		// Any access_size read into a register is zero extended, so the
		// whole register is zero.
		markRegConstZero(&cur.regs[dstRegno])
	} else {
		// Misc data was read from the stack.
		markRegUnknown(&cur.regs[dstRegno])
	}
}

// checkStackReadFixedOff is check_stack_read_fixed_off.
func (e *env) checkStackReadFixedOff(rs *funcState, off, size, dstRegno int) error {
	cur := e.curState.curFunc()
	slot := -off - 1
	spi := slot / regSize
	ss := &rs.stack[spi]
	stype := &ss.slotType
	reg := &ss.spilled

	if ss.isSpilledReg() {
		spillSize := ss.spillSize()
		if size != regSize || spillSize != regSize {
			if reg.typ != scalarValue {
				e.log.printf("invalid size of register fill\n")
				return linuxerr.EACCES
			}
			if size <= spillSize && stackNarrowAccessOK(off, size, spillSize) {
				if dstRegno < 0 {
					return nil
				}
				// coerce_scalar_to_size adjusts the boundaries.
				cur.regs[dstRegno] = *reg
				e.equationsFill(rs, spi, size)
				return nil
			}
			// The low bytes are from the spill.
			fillExceedsSpill := size > spillSize && off%regSize == 0
			if fillExceedsSpill {
				e.equationsFill(rs, spi, spillSize)
			}
			spillCnt, zeroCnt := 0, 0
			for i := 0; i < size; i++ {
				switch t := stype[(slot-i)%regSize]; {
				case t == stackSpill:
					spillCnt++
				case t == stackMisc, t == stackInvalid:
				case t == stackZero:
					zeroCnt++
				case t == stackPoison:
					e.log.printf("reading from stack off %d+%d size %d, slot poisoned by dead code elimination\n", off, i, size)
					return linuxerr.EACCES
				default:
					e.log.printf("invalid read from stack off %d+%d size %d\n", off, i, size)
					return linuxerr.EACCES
				}
			}
			if dstRegno < 0 {
				return nil
			}
			switch {
			case spillCnt == size && reg.varOff.EqualsConst(0):
				markRegConstZero(&cur.regs[dstRegno])
			case zeroCnt == size:
				// Similarly to mark_reg_stack_read(), preserve zeroes.
				markRegConstZero(&cur.regs[dstRegno])
			default:
				e.markRegStackRead(rs, off, off+size, dstRegno)
				if fillExceedsSpill {
					scalarIntersect(&cur.regs[dstRegno].scalar, &reg.scalar, uint32(spillSize*8))
				}
			}
		} else if dstRegno >= 0 {
			// Restore register state from stack.
			cur.regs[dstRegno] = *reg
			e.equationsFill(rs, spi, size)
		}
		// dst_regno == -1 and a pointer: leaking it is fine (allow_ptr_leaks).
		return nil
	}
	for i := 0; i < size; i++ {
		switch t := stype[(slot-i)%regSize]; t {
		case stackMisc, stackZero, stackInvalid:
			continue
		case stackPoison:
			e.log.printf("reading from stack off %d+%d size %d, slot poisoned by dead code elimination\n", off, i, size)
		default:
			e.log.printf("invalid read from stack off %d+%d size %d\n", off, i, size)
		}
		return linuxerr.EACCES
	}
	if dstRegno >= 0 {
		e.markRegStackRead(rs, off, off+size, dstRegno)
	}
	return nil
}

// checkStackReadVarOff is check_stack_read_var_off.
func (e *env) checkStackReadVarOff(reg *regState, argno uint8, off, size, dstRegno int) error {
	if err := e.checkStackRangeInitialized(reg, argno, off, size, false, false, nil); err != nil {
		return err
	}
	minOff := int(reg.r64.smin()) + off
	maxOff := int(reg.r64.smax()) + off
	e.markRegStackRead(e.curState.curFunc(), minOff, maxOff+size, dstRegno)
	return nil
}

// checkStackRead is check_stack_read: dstRegno is -1 if the value does not
// go to a register.
func (e *env) checkStackRead(reg *regState, argno uint8, off, size, dstRegno int) error {
	st := e.curState.curFunc()
	// Some accesses are only permitted with a static offset.
	varOff := !reg.varOff.IsConst()
	if dstRegno < 0 && varOff {
		e.log.printf("variable offset stack pointer cannot be passed into helper function; var_off=%s off=%d size=%d\n",
			reg.varOff, off, size)
		return linuxerr.EACCES
	}
	if !varOff && dstRegno >= 0 && size != regSize {
		ss := &st.stack[(-off-int(reg.varOff.Value)-1)/regSize]
		// A part of a pointer is a number, as with a variable offset.
		varOff = ss.isSpilledReg() && !ss.isSpilledScalarReg()
	}
	if !varOff {
		return e.checkStackReadFixedOff(st, off+int(reg.varOff.Value), size, dstRegno)
	}
	return e.checkStackReadVarOff(reg, argno, off, size, dstRegno)
}

// checkStackWrite is check_stack_write.
func (e *env) checkStackWrite(reg *regState, off, size, valueRegno int) error {
	st := e.curState.curFunc()
	if reg.varOff.IsConst() {
		return e.checkStackWriteFixedOff(st, off+int(reg.varOff.Value), size, valueRegno)
	}
	return e.checkStackWriteVarOff(st, reg, off, size, valueRegno)
}

// rawMem is what check_stack_range_initialized reads of struct
// bpf_call_arg_meta for one argument: the helper writes the buffer
// (uninit), and its size is a variable (varSize). size is where the raw
// mode leaves the size (arg_raw_mem.size).
type rawMem struct {
	uninit, varSize bool
	size            int
}

// checkStackRangeInitialized is check_stack_range_initialized: reg + off
// reads (or, with write, may write) accessSize bytes. A negative accessSize
// is for global subprogram arguments, which do not exist here.
func (e *env) checkStackRangeInitialized(reg *regState, argno uint8, off, accessSize int,
	zeroSizeAllowed, write bool, meta *rawMem) error {
	st := e.curState.curFunc()
	clobber := write
	uninit := clobber && meta != nil && meta.uninit
	varSize := meta != nil && meta.varSize
	rawMode := uninit && e.allowUninitStack && !varSize
	allowPoison := clobber

	if accessSize == 0 && !zeroSizeAllowed {
		e.log.printf("invalid zero-sized read\n")
		return linuxerr.EACCES
	}
	if err := e.checkStackAccessWithinBounds(reg, argno, off, accessSize, write); err != nil {
		return err
	}
	var minOff, maxOff int
	if reg.varOff.IsConst() {
		minOff = int(reg.varOff.Value) + off
		maxOff = minOff
	} else {
		// The call may touch any byte in the possible range, but does not
		// definitely initialize all of it. Fall back to ordinary stack
		// checks.
		rawMode = false
		minOff = int(reg.r64.smin()) + off
		maxOff = int(reg.r64.smax()) + off
	}
	if rawMode {
		meta.size = accessSize
		return nil
	}
	for i := minOff; i < maxOff+accessSize; i++ {
		// The byte is between two accesses.
		if reg.step > 1 && !varSize && int(imod(int64(i-off)-int64(reg.base), reg.step)) >= accessSize {
			continue
		}
		slot := -i - 1
		spi := slot / regSize
		if len(st.stack)*regSize <= slot {
			e.log.printf("allocated_stack too small\n")
			return linuxerr.EFAULT
		}
		ss := &st.stack[spi]
		stype := &ss.slotType[slot%regSize]
		switch {
		case *stype == stackMisc:
			continue
		case *stype == stackZero || (*stype == stackInvalid && (uninit || e.allowUninitStack)):
			if clobber && (*stype != stackInvalid || e.allowUninitStack) {
				// A helper can write anything into the stack.
				*stype = stackMisc
			}
			continue
		case *stype == stackSpill:
			// allow_ptr_leaks: a spilled pointer is a number here.
			if clobber {
				markRegUnknown(&ss.spilled)
				for j := range ss.slotType {
					scrubSpilledSlot(&ss.slotType[j])
				}
			}
			continue
		case *stype == stackPoison && allowPoison:
			if uninit && e.allowUninitStack {
				*stype = stackMisc
			}
			continue
		case *stype == stackPoison:
			e.log.printf("reading from stack R%d off %d+%d size %d, slot poisoned by dead code elimination\n",
				argno, minOff, i-minOff, accessSize)
		case reg.varOff.IsConst():
			e.log.printf("invalid read from stack R%d off %d+%d size %d\n", argno, minOff, i-minOff, accessSize)
		default:
			e.log.printf("invalid read from stack R%d var_off %s+%d size %d\n", argno, reg.varOff, i-minOff, accessSize)
		}
		return linuxerr.EACCES
	}
	return nil
}
