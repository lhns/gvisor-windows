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

// Pointer arithmetic: kernel/bpf/verifier.c at Linux a79543c1
// (adjust_ptr_min_max_vals, check_reg_sane_offset_scalar,
// sanitize_check_bounds). The Spectre masking (sanitize_ptr_alu) is for
// unprivileged loads only and is not here; neither is arena arithmetic.

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

var aluNames = [...]string{"+", "-", "*", "/", "|", "&", "<<", ">>", "neg", "%", "^", "=", "s>>", "endian"}

func aluString(opcode uint8) string { return aluNames[opcode>>4] }

// checkRegSaneOffsetScalar is check_reg_sane_offset_scalar.
func (e *env) checkRegSaneOffsetScalar(reg *regState, t regType) bool {
	known := reg.varOff.IsConst()
	val := int64(reg.varOff.Value)
	smin := reg.r64.smin()
	if known && val <= -maxVarOff {
		e.log.printf("math between %s pointer and %d is not allowed\n", regTypeStr(t), val)
		return false
	}
	if smin == -1<<63 {
		e.log.printf("math between %s pointer and register with unbounded min value is not allowed\n", regTypeStr(t))
		return false
	}
	if smin <= -maxVarOff {
		e.log.printf("value %d makes %s pointer be out of bounds\n", smin, regTypeStr(t))
		return false
	}
	return true
}

// adjustPtrMinMaxVals is adjust_ptr_min_max_vals: dst = ptr <op> off, where
// off is a scalar and ptr a pointer. ptrRegno is the register of the
// pointer. For "scalar += pointer" dst is not ptr.
func (e *env) adjustPtrMinMaxVals(in *linux.EBPFInstruction, ptrRegno uint8, ptr, off *regState) error {
	regs := e.curState.regs()
	dst := &regs[in.Registers&0xf]
	opcode := in.Code & 0xf0
	known := off.varOff.IsConst()
	smin, smax := off.r64.smin(), off.r64.smax()
	umin, umax := off.r64.umin(), off.r64.umax()

	// Only 64-bit += and -= keep a pointer. Any other op makes a number of
	// it, which is fine when the program may see values of pointers anyway.
	toScalar := opcode != ebpf.OpADD && opcode != ebpf.OpSUB

	if (known && (smin != smax || umin != umax)) || smin > smax || umin > umax {
		// Taint dst if the offset had invalid bounds derived from e.g. dead
		// branches.
		markRegUnknown(dst)
		return nil
	}
	if in.Code&7 != ebpf.ClassALU64 && !toScalar {
		// 32-bit ALU ops on pointers produce (meaningless) scalars.
		markRegUnknown(dst)
		return nil
	}
	if ptr.typ&ptrMaybeNull != 0 {
		e.log.printf("R%d pointer arithmetic on %s prohibited, null-check it first\n", in.Registers&0xf, regTypeStr(ptr.typ))
		return linuxerr.EACCES
	}
	switch baseType(ptr.typ) {
	case ptrToCtx, ptrToMapValue, ptrToMapKey, ptrToStack, ptrToPacketMeta, ptrToPacket,
		ptrToTPBuffer, ptrToBTFID, ptrToMem, ptrToBuf, ptrToFunc, constPtrToDynptr:
	case ptrToFlowKeys:
		if !known {
			return e.ptrArithProhibited(in, ptr)
		}
	case constPtrToMap:
		// smin represents the known value.
		if !(known && smin == 0 && opcode == ebpf.OpADD) {
			return e.ptrArithProhibited(in, ptr)
		}
	default:
		return e.ptrArithProhibited(in, ptr)
	}
	if toScalar {
		markRegUnknown(dst)
		return nil
	}
	// For 'scalar += pointer', dst inherits the complete pointer register
	// state. Callers guarantee that this does not overwrite off.
	if dst != ptr {
		*dst = *ptr
	}
	// A far pointer that comes back leaves its copies.
	e.blurFarOffset(dst)

	if !e.checkRegSaneOffsetScalar(off, ptr.typ) {
		return linuxerr.EINVAL
	}
	// Pointer types do not carry 32-bit bounds at the moment.
	markScalar32Unbounded(&dst.scalar)
	minLen := pktMinLen(ptr)

	switch opcode {
	case ebpf.OpADD:
		// dst gets the pointer type and, since some integer was added to
		// the pointer, a new id if it's a packet pointer: this creates a
		// new base pointer.
		scalarAdd(&dst.scalar, &dst.scalar, &off.scalar)
		if typeIsPktPointer(ptr.typ) {
			if !known {
				dst.id = e.newID()
			}
			// The range is what umax of the pointer may get to, see
			// check_packet_access(). Clear it if the addend may be
			// negative, or if umax got to it: it permits no byte at or
			// after the pointer. Also clear AT_PKT_END / BEYOND_PKT_END
			// from a prior comparison, as any pointer arithmetic
			// invalidates them.
			if dst.rng < 0 || (!known && (smin < 0 || dst.r64.umax() >= uint64(dst.rng))) {
				dst.rng = 0
			}
		}
	case ebpf.OpSUB:
		if dst != ptr {
			e.log.printf("R%d tried to subtract pointer from scalar\n", in.Registers&0xf)
			return linuxerr.EACCES
		}
		// FP is not subtracted from (JITs might not be able to deal with
		// it).
		if ptr.typ == ptrToStack {
			e.log.printf("R%d subtraction from stack pointer prohibited\n", in.Registers&0xf)
			return linuxerr.EACCES
		}
		dst.r64 = cnum64Sub(ptr.r64, off.r64)
		dst.varOff = ebpf.TnumSub(ptr.varOff, off.varOff)
		if typeIsPktPointer(ptr.typ) {
			if !known {
				dst.id = e.newID()
			}
			// Clear the range if the subtrahend may be negative: the
			// pointer could move past its bounds.
			if (!known && smin < 0) || dst.rng < 0 {
				dst.rng = 0
			}
		}
		scalarStepReset(&dst.scalar)
	case ebpf.OpAND, ebpf.OpOR, ebpf.OpXOR:
		e.log.printf("R%d bitwise operator %s on pointer prohibited\n", in.Registers&0xf, aluString(opcode))
		return linuxerr.EACCES
	default:
		e.log.printf("R%d pointer arithmetic with %s operator prohibited\n", in.Registers&0xf, aluString(opcode))
		return linuxerr.EACCES
	}

	// A packet pointer that keeps its id or range is checked against a
	// range set from the checked pointer's umax, so var_off must not
	// tighten its umax. r32 must still match var_off.
	smaxDst := dst.r64.smax()
	if typeIsPktPointer(dst.typ) && (known || (opcode == ebpf.OpSUB && dst.rng > 0)) {
		updateScalar32Bounds(&dst.scalar)
	} else {
		scalarBoundsSync(&dst.scalar)
	}
	if typeIsPktPointer(dst.typ) {
		dst.pktMinLen = minLen
	}
	trimPktRange(dst, smaxDst)
	e.blurFarOffset(dst)
	return nil
}

func (e *env) ptrArithProhibited(in *linux.EBPFInstruction, ptr *regState) error {
	e.log.printf("R%d pointer arithmetic on %s prohibited\n", in.Registers&0xf, regTypeStr(ptr.typ))
	return linuxerr.EACCES
}
