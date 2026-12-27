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

// Constant registers and dead branches: kernel/bpf/const_fold.c at Linux
// a79543c1 (bpf_compute_const_regs, bpf_prune_dead_branches).
//
// A forward dataflow analysis finds, at every instruction, the registers
// that hold a 64-bit constant on every path; a conditional jump on such
// registers is rewritten to an unconditional one, which removes dead edges
// before the main pass. Not ported: the folding of loads from the values of
// read-only maps (CONST_ARG_MAP_VALUE loads are unknown here, as for a map
// that is not read-only), subprogram pointers and the stack-argument and
// arena instructions (all out of scope, ADR 0079).

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

type constArgState uint8

const (
	constArgUnvisited constArgState = iota // instruction not yet reached
	constArgUnknown                        // register value not a known constant
	constArgConst                          // register holds a known 64-bit constant
	constArgMapPtr                         // register holds a map pointer, mapIndex is set
	constArgMapValue                       // register points to map value data, val is offset
)

type constArgInfo struct {
	state    constArgState
	mapIndex uint32
	val      uint64
}

var constUnknown = constArgInfo{state: constArgUnknown}

func (c *constArgInfo) isConst() bool    { return c.state == constArgConst }
func (c *constArgInfo) isUnknown() bool  { return c.state == constArgUnknown }
func (c *constArgInfo) isMapValue() bool { return c.state == constArgMapValue }

// constRegXfer is const_reg_xfer: the output register state from an
// instruction.
func (e *env) constRegXfer(out *[ebpf.NumRegs]constArgInfo, idx int) {
	in := &e.raw[idx]
	class := in.Code & 7
	dstNo, srcNo := in.Registers&0xf, in.Registers>>4
	dst := &out[dstNo]
	var src *constArgInfo
	if int(srcNo) < ebpf.NumRegs {
		src = &out[srcNo]
	} else {
		src = &constUnknown
	}
	imm := in.Immediate
	opcode := in.Code&0xf0 | in.Code&ebpf.SrcX

	switch class {
	case ebpf.ClassALU, ebpf.ClassALU64:
		switch opcode {
		case ebpf.OpMOV: // | K
			dst.state = constArgConst
			dst.val = uint64(int64(imm))
		case ebpf.OpMOV | ebpf.SrcX:
			*dst = *src
			// A non-zero offset (MOVSX) is rejected earlier.
		case ebpf.OpADD:
			if !dst.isConst() && !dst.isMapValue() {
				*dst = constUnknown
				break
			}
			dst.val += uint64(int64(imm))
		case ebpf.OpSUB:
			if !dst.isConst() && !dst.isMapValue() {
				*dst = constUnknown
				break
			}
			dst.val -= uint64(int64(imm))
		case ebpf.OpAND:
			if !dst.isConst() {
				if imm == 0 {
					dst.state = constArgConst
					dst.val = 0
				} else {
					*dst = constUnknown
				}
				break
			}
			dst.val &= uint64(int64(imm))
		case ebpf.OpAND | ebpf.SrcX:
			if dst.isConst() && dst.val == 0 {
				break // 0 & x == 0
			}
			if src.isConst() && src.val == 0 {
				dst.state = constArgConst
				dst.val = 0
				break
			}
			if !dst.isConst() || !src.isConst() {
				*dst = constUnknown
				break
			}
			dst.val &= src.val
		default:
			*dst = constUnknown
		}
		if class == ebpf.ClassALU {
			if dst.isConst() {
				dst.val = uint64(uint32(dst.val))
			} else if !dst.isUnknown() {
				*dst = constUnknown
			}
		}
	case ebpf.ClassLD:
		mode := in.Code & 0xe0
		if mode == ebpf.ModeABS || mode == ebpf.ModeIND {
			e.constClobberCall(out)
			break
		}
		if mode != ebpf.ModeIMM || in.Code&0x18 != ebpf.SizeDW {
			break
		}
		switch srcNo {
		case ebpf.PseudoMapValue, ebpf.PseudoMapIdxValue:
			dst.state = constArgMapValue
			dst.mapIndex = uint32(e.mapIdx[idx]) - 1
			dst.val = uint64(uint32(e.raw[idx+1].Immediate))
		case ebpf.PseudoMapFD, ebpf.PseudoMapIdx:
			dst.state = constArgMapPtr
			dst.mapIndex = uint32(e.mapIdx[idx]) - 1
		case 0:
			dst.state = constArgConst
			dst.val = uint64(uint32(imm)) | uint64(uint32(e.raw[idx+1].Immediate))<<32
		default:
			*dst = constUnknown
		}
	case ebpf.ClassLDX:
		// The source folds a load from the value of a read-only map.
		*dst = constUnknown
	case ebpf.ClassJMP:
		// Both 'call imm' and 'callx reg' clobber caller saved registers.
		if in.Code&0xf0 == ebpf.OpCALL {
			e.constClobberCall(out)
		}
	}
	// do_check() has only a range for a far offset.
	if dst.isMapValue() && absI64(int64(dst.val)) >= 1<<29 {
		*dst = constUnknown
	}
}

func absI64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

func (e *env) constClobberCall(out *[ebpf.NumRegs]constArgInfo) {
	for r := 0; r <= 5; r++ {
		out[r] = constUnknown
	}
}

// constRegJoin is const_reg_join: merge an output state into a successor's
// input state.
func constRegJoin(target, out *[ebpf.NumRegs]constArgInfo) bool {
	changed := false
	for r := 0; r < ebpf.NumRegs; r++ {
		old, new := &target[r], &out[r]
		if old.state == constArgUnvisited && new.state != constArgUnvisited {
			*old = *new
			changed = true
		} else if !old.isUnknown() && old.state != constArgUnvisited &&
			(new.state != old.state || new.val != old.val || new.mapIndex != old.mapIndex) {
			old.state = constArgUnknown
			changed = true
		}
	}
	return changed
}

// computeConstRegs is bpf_compute_const_regs. The result is the registers
// that are constants (that fit in 32 bits) before each instruction.
func (e *env) computeConstRegs() error {
	n := len(e.raw)
	in := make([][ebpf.NumRegs]constArgInfo, n)
	// The entry of the (only) function: all registers unknown.
	for r := range in[0] {
		in[0][r] = constUnknown
	}
	for {
		if err := e.addCostAndCheck(uint64(len(e.postorder))*2, costXreg); err != nil {
			return err
		}
		changed := false
		for i := len(e.postorder) - 1; i >= 0; i-- {
			idx := e.postorder[i]
			out := in[idx]
			e.constRegXfer(&out, idx)
			for _, s := range e.insnSuccessors(idx) {
				changed = constRegJoin(&in[s], &out) || changed
			}
		}
		if !changed {
			break
		}
	}
	// Save the constants into the aux data: the value if it fits into 32 bits.
	e.constRegMask = make([]uint16, n)
	e.constRegVals = make([][10]uint32, n)
	for i := 0; i < n; i++ {
		for r := 0; r < 10; r++ {
			c := &in[i][r]
			if c.state == constArgConst && c.val == uint64(uint32(c.val)) {
				e.constRegMask[i] |= 1 << r
				e.constRegVals[i][r] = uint32(c.val)
			}
		}
	}
	return nil
}

// evalConstBranch is eval_const_branch: 1, 0, or -1 for an unknown opcode.
func evalConstBranch(opcode uint8, dst, src uint64) int {
	b := func(v bool) int {
		if v {
			return 1
		}
		return 0
	}
	switch opcode & 0xf0 {
	case ebpf.OpJEQ:
		return b(dst == src)
	case ebpf.OpJNE:
		return b(dst != src)
	case ebpf.OpJGT:
		return b(dst > src)
	case ebpf.OpJGE:
		return b(dst >= src)
	case ebpf.OpJLT:
		return b(dst < src)
	case ebpf.OpJLE:
		return b(dst <= src)
	case ebpf.OpJSGT:
		return b(int64(dst) > int64(src))
	case ebpf.OpJSGE:
		return b(int64(dst) >= int64(src))
	case ebpf.OpJSLT:
		return b(int64(dst) < int64(src))
	case ebpf.OpJSLE:
		return b(int64(dst) <= int64(src))
	case ebpf.OpJSET:
		return b(dst&src != 0)
	}
	return -1
}

// pruneDeadBranches is bpf_prune_dead_branches: conditional branches with a
// constant outcome become unconditional jumps. The caller's instructions are
// not touched (e.raw is a copy).
func (e *env) pruneDeadBranches() error {
	changed := false
	for i := range e.raw {
		in := &e.raw[i]
		class := in.Code & 7
		op := in.Code & 0xf0
		// bpf_insn_is_cond_jump: a JMP or JMP32 that is not JA, CALL or EXIT.
		if (class != ebpf.ClassJMP && class != ebpf.ClassJMP32) ||
			op == ebpf.OpJA || op == ebpf.OpCALL || op == ebpf.OpEXIT {
			continue
		}
		dstNo, srcNo := in.Registers&0xf, in.Registers>>4
		if i >= len(e.constRegMask) || e.constRegMask[i]&(1<<dstNo) == 0 {
			continue
		}
		dstVal := uint64(e.constRegVals[i][dstNo])
		var srcVal uint64
		if in.Code&ebpf.SrcX == 0 {
			srcVal = uint64(int64(in.Immediate))
		} else {
			if e.constRegMask[i]&(1<<srcNo) == 0 {
				continue
			}
			srcVal = uint64(e.constRegVals[i][srcNo])
		}
		if class == ebpf.ClassJMP32 {
			// The (s32) cast maps the 32-bit range into two u64 sub-ranges
			// whose order is preserved, the second above the first.
			dstVal = uint64(int64(int32(dstVal)))
			srcVal = uint64(int64(int32(srcVal)))
		}
		taken := evalConstBranch(in.Code, dstVal, srcVal)
		if taken < 0 {
			e.log.printf("Unknown conditional jump %x\n", in.Code)
			return linuxerr.EFAULT
		}
		off := int16(0)
		if taken == 1 {
			off = in.Offset
		}
		*in = linux.EBPFInstruction{Code: ebpf.ClassJMP | ebpf.OpJA, Offset: off}
		changed = true
	}
	if changed {
		// The CFG has changed.
		e.computePostorder()
	}
	return nil
}
