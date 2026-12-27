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

// The instruction checks of the main pass: kernel/bpf/verifier.c at Linux
// a79543c1 (do_check, do_check_block, do_check_insn, flow_drain, push_stack,
// check_reg_arg, check_alu_op, adjust_reg_min_max_vals,
// adjust_scalar_min_max_vals, maybe_fork_scalars, check_cond_jmp_op,
// refine_live_branch, check_ld_imm, process_bpf_exit_full,
// check_return_code, reg_bounds_sanity_check, do_check_common's start state)
// over scalars only.
//
// Register typing (memory access, pointer arithmetic, pointer operands of
// jumps, map loads) is in memaccess.go, stack.go, ptralu.go and branch.go.
// CALL (check_helper_call) is in call.go.
//
// The source continues past an error that may not be real
// (error_is_recoverable, skip_unproven_insn, passes.go) and collects the
// unproven insns. The path-sensitive run that decides (find_failing_path) and
// the equation hooks are 4b and 4c: the first error of the last pass is the
// verdict.

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// What do_check_insn returns besides an error.
const (
	retNext        = 0
	retIdxUpdated  = 1 // INSN_IDX_UPDATED: env->insn_idx is the next insn
	retProcessExit = 2 // PROCESS_BPF_EXIT
)

// The kinds of register argument, enum bpf_reg_arg_type.
type regArg int

const (
	srcOp       regArg = iota // reg is read
	dstOp                     // reg is written, and marked unknown
	dstOpNoMark               // reg is written, the insn sets it
)

// stackElem is struct bpf_verifier_stack_elem.
type stackElem struct {
	st          *verifierState
	insnIdx     int
	prevInsnIdx int
	again       bool
}

// pushStack is push_stack: a copy of the current state to deliver to
// insnIdx once the insn is done.
func (e *env) pushStack(insnIdx, prevInsnIdx int) (*verifierState, error) {
	cp := copyVerifierState(e.curState)
	e.head = append(e.head, &stackElem{st: cp, insnIdx: insnIdx, prevInsnIdx: prevInsnIdx})
	e.addCost(uint64(xregCount(cp)), costCopy)
	return cp, e.checkLimits()
}

// flowDrain is flow_drain: deliver the states that the insn pushed, last
// pushed first.
func (e *env) flowDrain() error {
	var err error
	for len(e.head) > 0 {
		elem := e.head[len(e.head)-1]
		e.head = e.head[:len(e.head)-1]
		if err == nil {
			err = e.flowDeliver(elem.st, elem.insnIdx, elem.prevInsnIdx, elem.again)
		}
	}
	return err
}

// checkRegArg is check_reg_arg.
func (e *env) checkRegArg(regno uint8, t regArg) error {
	regs := e.curState.regs()
	if t == srcOp {
		// Check whether register used as source operand can be read.
		if regs[regno].typ == notInit {
			e.log.printf("R%d !read_ok\n", regno)
			return linuxerr.EACCES
		}
		return nil
	}
	// Check whether register used as dest operand can be written to.
	if regno == ebpf.RegFP {
		e.log.printf("frame pointer is read only\n")
		return linuxerr.EACCES
	}
	if t == dstOp {
		markRegUnknown(&regs[regno])
	}
	return nil
}

// decodeInsn is the ebpf.Insn that scalarAlu takes.
func decodeInsn(in *linux.EBPFInstruction) *ebpf.Insn {
	return &ebpf.Insn{
		Op: in.Code, Dst: in.Registers & 0xf, Src: in.Registers >> 4, Off: in.Offset, Imm: in.Immediate,
	}
}

// regBoundsSanityCheck is reg_bounds_sanity_check: a register that has no
// value is not a verifier bug, the path is infeasible and the register
// forgets what it knew. (A malformed base or step would be a bug; the
// scalar functions keep that invariant.)
func (e *env) regBoundsSanityCheck(r *regState, ctx string) {
	s := &r.scalar
	var msg string
	switch {
	case rangeBoundsViolation(s):
		msg = "range bounds violation"
	case constTnumRangeMismatch(s):
		msg = "const tnum out of sync with range bounds"
	case constTnumRangeMismatch32(s):
		msg = "const subreg tnum out of sync with range bounds"
	case s.step == 0 || s.base >= s.step:
		msg = "invalid base/step"
	default:
		return
	}
	e.log.printf("REG INVARIANTS VIOLATION (%s): %s r64={.base=%#x, .size=%#x} "+
		"r32={.base=%#x, .size=%#x} var_off=(%#x, %#x) step=%d+%d\n",
		ctx, msg, s.r64.base, s.r64.size, s.r32.base, s.r32.size, s.varOff.Value, s.varOff.Mask,
		s.base, s.step)
	e.curState.infeasible = true
	markScalarUnbounded(s)
	scalarStepReset(s)
}

// adjustScalarMinMaxVals is adjust_scalar_min_max_vals: dst = dst <op> src
// for scalars. sanitize_needed is false for a privileged load.
func (e *env) adjustScalarMinMaxVals(in *linux.EBPFInstruction, dst *regState, src scalar) error {
	opcode := in.Code & 0xf0
	if (opcode == ebpf.OpAND || opcode == ebpf.OpOR) && src.varOff.IsConst() {
		if err := e.maybeForkScalars(in, dst, &src); err != nil {
			return err
		}
	}
	scalarAlu(&dst.scalar, &src, decodeInsn(in))
	return nil
}

// maybeForkScalars is maybe_fork_scalars: a value of -1 or 0 is two values
// that and/or treat very differently, so the insn is checked for each.
func (e *env) maybeForkScalars(in *linux.EBPFInstruction, dst *regState, src *scalar) error {
	var alu32 bool
	switch {
	case dst.r64.smin() == -1 && dst.r64.smax() == 0:
	case dst.r32.smin() == -1 && dst.r32.smax() == 0:
		alu32 = true
	default:
		return nil
	}
	// With a step only a later insn can find that a part has no value.
	scalarStepReset(&dst.scalar)
	branch, err := e.pushStack(e.insnIdx+1, e.insnIdx)
	if err != nil {
		return err
	}
	reg := &branch.regs()[in.Registers&0xf]
	if alu32 {
		markScalar32Known(&reg.scalar, 0)
		markScalar32Known(&dst.scalar, ^uint64(0))
	} else {
		markRegKnown(reg, 0)
		markRegKnown(dst, ^uint64(0))
	}
	e.equationsFork(branch, &reg.scalar)
	e.equationsFork(e.curState, &dst.scalar)
	// The insn is done with in the branch too.
	return e.adjustScalarMinMaxVals(in, reg, *src)
}

// adjustRegMinMaxVals is adjust_reg_min_max_vals.
func (e *env) adjustRegMinMaxVals(in *linux.EBPFInstruction) error {
	regs := e.curState.regs()
	dstNo, srcNo := in.Registers&0xf, in.Registers>>4
	dst := &regs[dstNo]
	var off regState
	var srcVal *scalar
	if in.Code&ebpf.SrcX != 0 {
		src := &regs[srcNo]
		if src.typ != scalarValue {
			if dst.typ != scalarValue {
				// Combining two pointers by any ALU op yields an arbitrary
				// scalar (allow_ptr_leaks).
				markRegUnknown(dst)
				return nil
			}
			// scalar += pointer: legal, but src and dst swap roles. The
			// scalar is a copy: dst gets the pointer.
			scalarOff := *dst
			return e.adjustPtrMinMaxVals(in, srcNo, src, &scalarOff)
		}
		if dst.typ != scalarValue {
			// pointer += scalar
			return e.adjustPtrMinMaxVals(in, dstNo, dst, src)
		}
		srcVal = &src.scalar
	} else {
		// Pretend the src is a reg with a known value.
		off.typ = scalarValue
		markRegKnown(&off, uint64(int64(in.Immediate)))
		if dst.typ != scalarValue {
			// pointer += K
			return e.adjustPtrMinMaxVals(in, dstNo, dst, &off)
		}
		srcVal = &off.scalar
	}
	return e.adjustScalarMinMaxVals(in, dst, *srcVal)
}

// checkAluOp is check_alu_op.
func (e *env) checkAluOp(in *linux.EBPFInstruction) error {
	regs := e.curState.regs()
	opcode := in.Code & 0xf0
	dstNo, srcNo := in.Registers&0xf, in.Registers>>4
	isX := in.Code&ebpf.SrcX != 0
	is64 := in.Code&7 == ebpf.ClassALU64
	var err error

	switch opcode {
	case ebpf.OpEND, ebpf.OpNEG:
		if err = e.checkRegArg(dstNo, srcOp); err != nil {
			return err
		}
		// is_pointer_value is false: allow_ptr_leaks.
		if regs[dstNo].typ == scalarValue {
			err = e.checkRegArg(dstNo, dstOpNoMark)
			if err == nil {
				err = e.adjustScalarMinMaxVals(in, &regs[dstNo], regs[dstNo].scalar)
			}
		} else {
			err = e.checkRegArg(dstNo, dstOp)
		}
		if err != nil {
			return err
		}
	case ebpf.OpMOV:
		if isX {
			if err = e.checkRegArg(srcNo, srcOp); err != nil {
				return err
			}
		}
		// Check dest operand, mark as required later.
		if err = e.checkRegArg(dstNo, dstOpNoMark); err != nil {
			return err
		}
		dst := &regs[dstNo]
		if isX {
			src := &regs[srcNo]
			if is64 {
				// R1 = R2: copy register state to dest reg.
				*dst = *src
			} else {
				// R1 = (u32) R2
				if src.typ == scalarValue {
					*dst = *src
				} else {
					markRegUnknown(dst)
				}
				scalarZext32(&dst.scalar)
				scalarBoundsSync(&dst.scalar)
			}
		} else {
			// R = imm: remember the value we stored into this reg. Clear
			// any state __mark_reg_known doesn't set.
			markRegUnknown(dst)
			dst.typ = scalarValue
			if is64 {
				markRegKnown(dst, uint64(int64(in.Immediate)))
			} else {
				markRegKnown(dst, uint64(uint32(in.Immediate)))
			}
		}
	default: // All other ALU ops: and, sub, xor, add, ...
		if isX {
			if err = e.checkRegArg(srcNo, srcOp); err != nil {
				return err
			}
		}
		if err = e.checkRegArg(dstNo, srcOp); err != nil {
			return err
		}
		if (opcode == ebpf.OpMOD || opcode == ebpf.OpDIV) && !isX && in.Immediate == 0 {
			e.log.printf("div by zero\n")
			return linuxerr.EINVAL
		}
		if (opcode == ebpf.OpLSH || opcode == ebpf.OpRSH || opcode == ebpf.OpARSH) && !isX {
			size := int32(32)
			if is64 {
				size = 64
			}
			if in.Immediate < 0 || in.Immediate >= size {
				e.log.printf("invalid shift %d\n", in.Immediate)
				return linuxerr.EINVAL
			}
		}
		if err = e.checkRegArg(dstNo, dstOpNoMark); err != nil {
			return err
		}
		if err = e.adjustRegMinMaxVals(in); err != nil {
			return err
		}
	}
	e.regBoundsSanityCheck(&regs[dstNo], "alu")
	return nil
}

// refineLiveBranch is refine_live_branch: one branch of the jump is dead and
// the current state takes the other one. reg1 and reg2 are the operands as
// that branch refines them.
func (e *env) refineLiveBranch(in *linux.EBPFInstruction, reg1, reg2 *regState) {
	regs := e.curState.regs()
	dstNo, srcNo := in.Registers&0xf, in.Registers>>4
	isX := in.Code&ebpf.SrcX != 0
	// is_branch_taken() knew the branch before it refined anything.
	if regValueEqual(reg1, &regs[dstNo]) && (!isX || regValueEqual(reg2, &regs[srcNo])) {
		return
	}
	// The fall-through branch of JSET forgets the ranges. Or this branch is
	// dead too: the path is infeasible. The registers are left as they are.
	empty := regIsEmpty(reg1) || regIsEmpty(reg2)
	e.curState.infeasible = e.curState.infeasible || empty
	if in.Code&0xf0 == ebpf.OpJSET || empty {
		return
	}
	e.regBoundsSanityCheck(reg1, "live_reg1")
	e.regBoundsSanityCheck(reg2, "live_reg2")
	regs[dstNo] = *reg1
	if isX {
		regs[srcNo] = *reg2
	}
}

// checkCondJmpOp is check_cond_jmp_op for scalar operands.
func (e *env) checkCondJmpOp(in *linux.EBPFInstruction) error {
	st := e.curState
	regs := st.regs()
	opcode := in.Code & 0xf0
	dstNo, srcNo := in.Registers&0xf, in.Registers>>4
	isX := in.Code&ebpf.SrcX != 0

	// Only conditional jumps are expected to reach here.
	if opcode == ebpf.OpJA || opcode > ebpf.OpJSLE {
		e.log.printf("invalid BPF_JMP/JMP32 opcode %x\n", opcode)
		return linuxerr.EINVAL
	}
	if err := e.checkRegArg(dstNo, srcOp); err != nil {
		return err
	}
	dst := &regs[dstNo]
	var fake regState
	src := &fake
	if isX {
		if err := e.checkRegArg(srcNo, srcOp); err != nil {
			return err
		}
		src = &regs[srcNo]
	} else {
		fake.typ = scalarValue
		markRegKnown(&fake, uint64(int64(in.Immediate)))
	}
	// Comparing pointers is allowed (allow_ptr_leaks).

	isJmp32 := in.Code&7 == ebpf.ClassJMP32
again:
	e.collectIvThresholds()
	// env->false_reg1 and the others: the operands for each branch.
	false1, false2, true1, true2 := *dst, *src, *dst, *src
	b := branchRegs{false1.scalar, false2.scalar, true1.scalar, true2.scalar}
	same := isX && dstNo == srcNo
	pred := e.isBranchTaken(dst, src, opcode, isJmp32, same, &b)
	false1.scalar, false2.scalar, true1.scalar, true2.scalar = b.f1, b.f2, b.t1, b.t2
	switch pred {
	case 1:
		// Only follow the goto, ignore fall-through (a privileged load does
		// not simulate the speculative path).
		e.refineLiveBranch(in, &true1, &true2)
		e.equationsJump(st, e.insnIdx, true)
		e.insnIdx += int(in.Offset)
		return nil
	case 0:
		e.refineLiveBranch(in, &false1, &false2)
		e.equationsJump(st, e.insnIdx, false)
		return nil
	}

	cut, err := e.cutRange(in, dstNo, &true1, &false1)
	if err == nil && !cut && isX {
		cut, err = e.cutRange(in, srcNo, &true2, &false2)
	}
	if err != nil {
		return err
	}
	if cut {
		goto again
	}
	other, err := e.pushStack(e.insnIdx+int(in.Offset)+1, e.insnIdx)
	if err != nil {
		return err
	}
	otherRegs := other.regs()

	// regs_bounds_sanity_check_branches.
	e.regBoundsSanityCheck(&true1, "true_reg1")
	e.regBoundsSanityCheck(&true2, "true_reg2")
	e.regBoundsSanityCheck(&false1, "false_reg1")
	e.regBoundsSanityCheck(&false2, "false_reg2")

	*dst = false1
	if isX {
		*src = false2
	}
	otherRegs[dstNo] = true1
	if isX {
		otherRegs[srcNo] = true2
	}

	// If one pointer register is compared to another pointer register,
	// check if PTR_MAYBE_NULL could be lifted: A maybe null and B not null
	// for JNE A, B: A is not null in the false branch; for JEQ A, B: A is
	// not null in the true branch.
	if !isJmp32 && isX && dst.typ != scalarValue && src.typ != scalarValue &&
		baseType(src.typ) != ptrToBTFID && baseType(dst.typ) != ptrToBTFID {
		var eq *[ebpf.NumRegs]regState
		switch opcode {
		case ebpf.OpJEQ:
			eq = otherRegs
		case ebpf.OpJNE:
			eq = regs
		}
		if eq != nil {
			// src == dst && dst != NULL => src != NULL
			if regNotNull(dst) && typeMayBeNull(src.typ) {
				eq[srcNo].typ &^= ptrMaybeNull
			}
			// src == dst && src != NULL => dst != NULL
			if regNotNull(src) && typeMayBeNull(dst.typ) {
				eq[dstNo].typ &^= ptrMaybeNull
			}
		}
	}

	// Detect if R == 0 where R is returned from bpf_map_lookup_elem(). Also
	// does the same detection for a register whose value is known to be 0.
	// Pointer comparisons are never JMP32.
	if !isJmp32 && (opcode == ebpf.OpJEQ || opcode == ebpf.OpJNE) && typeMayBeNull(dst.typ) &&
		((!isX && in.Immediate == 0) || (isX && registerIsNull(src))) {
		// Mark all identical registers in each branch as either safe or
		// unknown depending on R == 0 or R != 0.
		markPtrOrNullRegs(st, dstNo, opcode == ebpf.OpJNE)
		markPtrOrNullRegs(other, dstNo, opcode == ebpf.OpJEQ)
	} else {
		tryMatchPktPointers(in.Code, isX, dstNo, srcNo, dst, &regs[srcNo], st, other)
	}
	// last: the code above takes the operands of one branch for both
	e.equationsJump(st, e.insnIdx, false)
	e.equationsJump(other, e.insnIdx, true)
	return nil
}

// checkLdImm is check_ld_imm.
func (e *env) checkLdImm(in *linux.EBPFInstruction) error {
	if in.Code&0x18 != ebpf.SizeDW {
		e.log.printf("invalid BPF_LD_IMM insn\n")
		return linuxerr.EINVAL
	}
	dstNo, srcNo := in.Registers&0xf, in.Registers>>4
	if err := e.checkRegArg(dstNo, dstOp); err != nil {
		return err
	}
	dst := &e.curState.regs()[dstNo]
	if srcNo == 0 {
		imm := uint64(uint32(e.raw[e.insnIdx+1].Immediate))<<32 | uint64(uint32(in.Immediate))
		dst.typ = scalarValue
		markRegKnown(dst, imm)
		return nil
	}
	// All special src_reg cases are listed below: succeed with a typed
	// pointer after zeroing the offset, or fail.
	markRegKnownZero(dst)
	m := e.maps[e.mapIdx[e.insnIdx]-1]
	switch srcNo {
	case ebpf.PseudoMapValue:
		// The offset in the value is in the second slot (aux->map_off).
		markRegKnown(dst, uint64(uint32(e.raw[e.insnIdx+1].Immediate)))
		dst.typ = ptrToMapValue
		dst.mapPtr = m
		// We want reg->id to be the same (0) as map_value is not distinct.
	case ebpf.PseudoMapFD:
		dst.typ = constPtrToMap
		dst.mapPtr = m
	default:
		e.log.printf("unexpected src reg value for ldimm64\n")
		return linuxerr.EFAULT
	}
	return nil
}

// retvalRange is struct bpf_retval_range.
type retvalRange struct{ min, max int32 }

// returnRetvalRange is return_retval_range for the program types of ADR 0079.
// ok is false for a type with no range: the result may be anything (the
// default of the source's switch: socket filters, tc, XDP, tracepoints and
// kprobes). Types outside the ten of ADR 0079 are not handled.
func (e *env) returnRetvalRange() (r retvalRange, ok bool) {
	r = retvalRange{0, 1}
	switch e.req.Type {
	case linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR:
		switch e.req.ExpectedAttach {
		case linux.BPF_CGROUP_UDP4_RECVMSG, linux.BPF_CGROUP_UDP6_RECVMSG,
			linux.BPF_CGROUP_UNIX_RECVMSG,
			linux.BPF_CGROUP_INET4_GETPEERNAME, linux.BPF_CGROUP_INET6_GETPEERNAME,
			linux.BPF_CGROUP_UNIX_GETPEERNAME,
			linux.BPF_CGROUP_INET4_GETSOCKNAME, linux.BPF_CGROUP_INET6_GETSOCKNAME,
			linux.BPF_CGROUP_UNIX_GETSOCKNAME:
			r = retvalRange{1, 1}
		case linux.BPF_CGROUP_INET4_BIND, linux.BPF_CGROUP_INET6_BIND:
			r = retvalRange{0, 3}
		}
	case linux.BPF_PROG_TYPE_CGROUP_SKB:
		if e.req.ExpectedAttach == linux.BPF_CGROUP_INET_EGRESS {
			r = retvalRange{0, 3}
		}
	case linux.BPF_PROG_TYPE_CGROUP_SOCK, linux.BPF_PROG_TYPE_SOCK_OPS,
		linux.BPF_PROG_TYPE_CGROUP_DEVICE, linux.BPF_PROG_TYPE_CGROUP_SYSCTL,
		linux.BPF_PROG_TYPE_CGROUP_SOCKOPT:
	default:
		return r, false
	}
	return r, true
}

// checkReturnCode is check_return_code for the main program (R0).
func (e *env) checkReturnCode() error {
	const exitCtx = "At program exit"
	reg := &e.curState.regs()[0] // R0
	// R0 has to be readable at exit: the program wrote something into it.
	if err := e.checkRegArg(0, srcOp); err != nil {
		return err
	}
	// is_pointer_value is false: allow_ptr_leaks.
	rng, ok := e.returnRetvalRange()
	if !ok {
		return nil
	}
	if reg.typ != scalarValue {
		e.log.printf("%s the register R0 is not a known value (%s)\n", exitCtx, regTypeStr(reg.typ))
		return linuxerr.EINVAL
	}
	if !(int64(rng.min) <= reg.r64.smin() && reg.r64.smax() <= int64(rng.max)) {
		e.log.printf("%s the register R0 has", exitCtx)
		unknown := true
		if reg.r64.smin() > -1<<63 {
			e.log.printf(" smin=%d", reg.r64.smin())
			unknown = false
		}
		if reg.r64.smax() < 1<<63-1 {
			e.log.printf(" smax=%d", reg.r64.smax())
			unknown = false
		}
		if unknown {
			e.log.printf(" unknown scalar value")
		}
		e.log.printf(" should have been in [%d, %d]\n", rng.min, rng.max)
		return linuxerr.EINVAL
	}
	// The source notes that a CGROUP_SKB egress program returned more than 1
	// (prog->enforce_expected_attach_type); the Sentry has no use for it.
	return nil
}

// processBPFExit is process_bpf_exit_full for the main program.
func (e *env) processBPFExit() (int, error) {
	if err := e.checkResourceLeak("BPF_EXIT instruction in main prog"); err != nil {
		return 0, err
	}
	if err := e.checkReturnCode(); err != nil {
		return 0, err
	}
	return retProcessExit, nil
}

// doCheckInsn is do_check_insn.
func (e *env) doCheckInsn() (int, error) {
	in := &e.raw[e.insnIdx]
	switch class := in.Code & 7; class {
	case ebpf.ClassALU, ebpf.ClassALU64:
		return retNext, e.checkAluOp(in)
	case ebpf.ClassLDX:
		return retNext, e.checkLoadMem(in, false)
	case ebpf.ClassSTX:
		if in.Code&0xe0 == ebpf.ModeATOMIC {
			return retNext, e.checkAtomic(in)
		}
		return retNext, e.checkStoreReg(in, false)
	case ebpf.ClassST:
		return retNext, e.checkStoreImm(in)
	case ebpf.ClassJMP, ebpf.ClassJMP32:
		switch in.Code & 0xf0 {
		case ebpf.OpCALL:
			if in.Registers>>4 != 0 {
				// Subprogram and kernel function calls are rejected by
				// checkStructure.
				return retNext, linuxerr.EFAULT
			}
			return retNext, e.checkHelperCall(in)
		case ebpf.OpJA:
			e.insnIdx += int(jmpOffset(in)) + 1
			return retIdxUpdated, nil
		case ebpf.OpEXIT:
			return e.processBPFExit()
		}
		return retNext, e.checkCondJmpOp(in)
	case ebpf.ClassLD:
		switch in.Code & 0xe0 {
		case ebpf.ModeABS, ebpf.ModeIND:
			return retNext, e.checkLdAbs(in)
		case ebpf.ModeIMM:
			if err := e.checkLdImm(in); err != nil {
				return retNext, err
			}
			e.insnIdx++
			e.markSeen(e.insnIdx)
		}
		return retNext, nil
	}
	return retNext, linuxerr.EFAULT
}

// markSeen is sanitize_mark_insn_seen.
func (e *env) markSeen(idx int) {
	if !e.curState.speculative {
		e.seen[idx] = true
	}
}

// doCheckBlock is do_check_block: check the insns of the current state up
// to the next basic block start, then hand the state to the flow.
func (e *env) doCheckBlock(prevInsnIdx int) error {
	state := e.curState
	insnCnt := len(e.raw)
	again := prevInsnIdx == e.insnIdx
	for {
		if err := e.checkLimits(); err != nil {
			return err
		}
		e.prevInsnIdx = prevInsnIdx
		if e.insnIdx >= insnCnt {
			e.log.printf("invalid insn idx %d insn_cnt %d\n", e.insnIdx, insnCnt)
			return linuxerr.EFAULT
		}
		// account_processed_insn.
		e.insnProcessed++
		e.addCost(1, costInsn)
		state.lastInsnIdx = e.prevInsnIdx
		state.insnIdx = e.insnIdx
		e.markSeen(e.insnIdx)
		e.suspectAux[e.insnIdx] |= state.suspectLoops
		prevInsnIdx = e.insnIdx

		fromUnproven := e.readsFromUnproven()
		in := &e.raw[e.insnIdx]
		e.equationsBeforeInsn()
		ret, err := e.doCheckInsn()
		if err == nil {
			e.equationsAfterInsn()
		}
		switch {
		case errorIsRecoverable(err) && !e.pathSensitive:
			// A check failed: the insn is unproven. The pass goes on as if it
			// were proven, to find the other unproven insns.
			e.insnIdx = prevInsnIdx
			if e.sameInsnsUnproven() {
				return err
			}
			if fromUnproven {
				e.noteReadsFromUnproven(prevInsnIdx)
			} else {
				e.noteError(err)
			}
			ends, serr := e.skipUnprovenInsn(in)
			if serr != nil {
				return serr
			}
			if ends == retProcessExit {
				e.curState = nil
				return e.flowDrain()
			}
			e.markFromUnproven(prevInsnIdx, true)
			e.insnIdx += 1 + b2i(isLdimm64(in))
		case err != nil:
			return err
		case ret == retProcessExit:
			// The state is done: nothing of it is left for the flow.
			e.curState = nil
			return e.flowDrain()
		case ret == retNext:
			e.markFromUnproven(prevInsnIdx, fromUnproven)
			e.insnIdx++
		}

		// If the insn pushed a part, the current state is a part too.
		for _, elem := range e.head {
			again = again || elem.again
		}
		if err := e.flowDrain(); err != nil {
			return err
		}
		// The parts of a state meet at the next insn.
		if e.insnIdx < insnCnt && (again || e.flow.bbStarts[e.insnIdx]) {
			e.curState = nil
			return e.flowDeliver(state, e.insnIdx, prevInsnIdx, false)
		}
	}
}

// doCheck is do_check.
func (e *env) doCheck() error {
	// do_check_common: the state at the entry of the program.
	state := &verifierState{lastInsnIdx: -1}
	f := &funcState{}
	initFuncState(f, -1, 0, 0)
	state.frame = []*funcState{f}
	// The first argument is the context.
	f.regs[1].typ = ptrToCtx // R1
	markRegKnownZero(&f.regs[1])
	e.curState = state
	e.insnIdx = 0

	cost := e.cost
	err := e.flowDeliver(state, 0, -1, false)
	if e.pathSensitive && err == nil {
		// func_failing_path_budget: a function gets half of the budget that is left
		hops := (uint64(e.failingPathHops(&verifierState{insnIdx: 0})) + 1) * costState
		e.fp.budget = min(hops<<e.fp.budgetShift, e.fp.budget)
		e.fp.maxCost = e.cost + e.fp.budget/2
	}
	for err == nil && !(e.pathSensitive && e.cost >= e.fp.maxCost) {
		var prev int
		prev, err = e.flowNext()
		if err == errNoMorePending {
			return e.checkLimits()
		}
		if err != nil {
			break
		}
		e.chargeLoops(e.cost - cost)
		cost = e.cost
		// A pass logs one basic block at a time. A path-sensitive run logs a
		// full path.
		if e.pathSensitive && e.log.level&logLevel2 == 0 {
			e.log.buf = e.log.buf[:min(e.logPos, len(e.log.buf))]
		}
		err = e.doCheckBlock(prev)
		// a pass had no error at this insn, possibly with a state that has
		// more values
		if err != nil && e.pathSensitive && e.isErrorOfState(err) &&
			((e.curState != nil && (e.curState.infeasible || e.curState.equations.infeasible)) ||
				!e.failingPathMayEndAt(e.insnIdx)) {
			e.curState = nil
			e.head = nil
			err = nil
		}
	}
	// flowEdgeUnproven noted it with the state that failed
	if err != nil && !e.insnIsUnproven() {
		e.noteError(err)
	}
	e.runOverBudget = e.runOverBudget || err == nil
	return err
}
