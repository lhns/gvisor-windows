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

// Instruction-level checks before the main pass: the part of bpf_check()
// from add_subprogs() to check_and_resolve_insns() of kernel/bpf/verifier.c
// (Linux a79543c1): reserved fields, the opcode table (bpf_opcode_in_insntable
// of kernel/bpf/core.c), register numbers and the resolution of map
// references in LD_IMM64.
//
// Accepted deviations (ADR 0079, "Left out"): bpf-to-bpf calls, kfunc calls,
// BTF ids and function pointers (add_subprogs, add_kfuncs,
// check_pseudo_btf_id), cpu v4 opcodes (MEMSX, MOVSX, SDIV/SMOD, BSWAP, gotol
// and gotox, address space casts, uhmul/shmul), may_goto and the other
// atomic ops are EINVAL where Linux would go on.

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// enosys is -ENOTSUPP (errno 524) for the maps' direct value access.
var errNOTSUPP = linuxerr.ENOTSUPP

func insnClass(op uint8) uint8 { return op & 7 }

// opcodeInTable is bpf_opcode_in_insntable restricted to the instruction
// set of ebpf/isa.go: the cpu v4 forms are not in it.
func opcodeInTable(code uint8) bool {
	class := code & 7
	switch class {
	case ebpf.ClassALU, ebpf.ClassALU64:
		switch code & 0xf0 {
		case ebpf.OpNEG:
			return code&ebpf.SrcX == 0
		case ebpf.OpEND:
			// ALU64 | END is the v4 BSWAP.
			return class == ebpf.ClassALU
		case ebpf.OpADD, ebpf.OpSUB, ebpf.OpMUL, ebpf.OpDIV, ebpf.OpOR, ebpf.OpAND,
			ebpf.OpLSH, ebpf.OpRSH, ebpf.OpMOD, ebpf.OpXOR, ebpf.OpMOV, ebpf.OpARSH:
			return true
		}
		return false
	case ebpf.ClassLD:
		mode := code & 0xe0
		size := code & 0x18
		switch mode {
		case ebpf.ModeIMM:
			return size == ebpf.SizeDW
		case ebpf.ModeABS, ebpf.ModeIND:
			return size != ebpf.SizeDW
		}
		return false
	case ebpf.ClassLDX:
		return code&0xe0 == ebpf.ModeMEM
	case ebpf.ClassST:
		return code&0xe0 == ebpf.ModeMEM
	case ebpf.ClassSTX:
		switch code & 0xe0 {
		case ebpf.ModeMEM:
			return true
		case ebpf.ModeATOMIC:
			s := code & 0x18
			return s == ebpf.SizeW || s == ebpf.SizeDW
		}
		return false
	case ebpf.ClassJMP, ebpf.ClassJMP32:
		switch code & 0xf0 {
		case ebpf.OpJA, ebpf.OpCALL, ebpf.OpEXIT:
			// JMP32|JA is gotol, JA|X gotox, CALL|X callx, EXIT|X: v4 or
			// not valid.
			return class == ebpf.ClassJMP && code&ebpf.SrcX == 0
		case ebpf.OpJEQ, ebpf.OpJGT, ebpf.OpJGE, ebpf.OpJSET, ebpf.OpJNE, ebpf.OpJSGT,
			ebpf.OpJSGE, ebpf.OpJLT, ebpf.OpJLE, ebpf.OpJSLT, ebpf.OpJSLE:
			return true
		}
		return false
	}
	return false
}

// checkAluFields is check_alu_fields.
func (e *env) checkAluFields(in *linux.EBPFInstruction) error {
	class := in.Code & 7
	opcode := in.Code & 0xf0
	src, dst := in.Registers>>4, in.Registers&0xf
	_ = dst
	switch opcode {
	case ebpf.OpNEG:
		if in.Code&ebpf.SrcX != 0 || src != 0 || in.Offset != 0 || in.Immediate != 0 {
			e.log.printf("BPF_NEG uses reserved fields\n")
			return linuxerr.EINVAL
		}
		return nil
	case ebpf.OpEND:
		if src != 0 || in.Offset != 0 ||
			(in.Immediate != 16 && in.Immediate != 32 && in.Immediate != 64) ||
			(class == ebpf.ClassALU64 && in.Code&ebpf.SrcX != ebpf.EndToLE) {
			e.log.printf("BPF_END uses reserved fields\n")
			return linuxerr.EINVAL
		}
		return nil
	case ebpf.OpMOV:
		if in.Code&ebpf.SrcX != 0 {
			// A non-zero offset is MOVSX or an address space cast (cpu v4,
			// arena): EINVAL here, a different message in Linux.
			if in.Offset != 0 || in.Immediate != 0 {
				e.log.printf("BPF_MOV uses reserved fields\n")
				return linuxerr.EINVAL
			}
		} else if src != 0 || in.Offset != 0 {
			e.log.printf("BPF_MOV uses reserved fields\n")
			return linuxerr.EINVAL
		}
		return nil
	case ebpf.OpADD, ebpf.OpSUB, ebpf.OpAND, ebpf.OpOR, ebpf.OpXOR, ebpf.OpLSH, ebpf.OpRSH,
		ebpf.OpARSH, ebpf.OpMUL, ebpf.OpDIV, ebpf.OpMOD:
		// is_valid_alu_variant: off must be 0 (1 is SDIV/SMOD and the high
		// multiplications are cpu v4).
		if in.Offset != 0 ||
			(in.Code&ebpf.SrcX != 0 && in.Immediate != 0) ||
			(in.Code&ebpf.SrcX == 0 && src != 0) {
			e.log.printf("BPF_ALU uses reserved fields\n")
			return linuxerr.EINVAL
		}
		return nil
	}
	e.log.printf("invalid BPF_ALU opcode %x\n", opcode)
	return linuxerr.EINVAL
}

// checkJmpFields is check_jmp_fields.
func (e *env) checkJmpFields(in *linux.EBPFInstruction) error {
	class := in.Code & 7
	opcode := in.Code & 0xf0
	src, dst := in.Registers>>4, in.Registers&0xf
	switch opcode {
	case ebpf.OpCALL:
		if in.Code&ebpf.SrcX != 0 ||
			(src != ebpf.PseudoKfuncCall && in.Offset != 0) ||
			(src != 0 && src != ebpf.PseudoCall && src != ebpf.PseudoKfuncCall) ||
			dst != 0 || class == ebpf.ClassJMP32 {
			e.log.printf("BPF_CALL uses reserved fields\n")
			return linuxerr.EINVAL
		}
		return nil
	case ebpf.OpJA:
		if src != 0 || dst != 0 ||
			(class == ebpf.ClassJMP && in.Immediate != 0) ||
			(class == ebpf.ClassJMP32 && in.Offset != 0) {
			e.log.printf("BPF_JA uses reserved fields\n")
			return linuxerr.EINVAL
		}
		return nil
	case ebpf.OpEXIT:
		// Only the verifier emits unwind_exit (src_reg > 0).
		if in.Code&ebpf.SrcX != 0 || in.Immediate != 0 || src != 0 || dst != 0 || class == ebpf.ClassJMP32 {
			e.log.printf("BPF_EXIT uses reserved fields\n")
			return linuxerr.EINVAL
		}
		return nil
	}
	if in.Code&ebpf.SrcX != 0 {
		if in.Immediate != 0 {
			e.log.printf("BPF_JMP/JMP32 uses reserved fields\n")
			return linuxerr.EINVAL
		}
	} else if src != 0 {
		e.log.printf("BPF_JMP/JMP32 uses reserved fields\n")
		return linuxerr.EINVAL
	}
	return nil
}

// checkInsnFields is check_insn_fields.
func (e *env) checkInsnFields(in *linux.EBPFInstruction) error {
	src, dst := in.Registers>>4, in.Registers&0xf
	switch in.Code & 7 {
	case ebpf.ClassALU, ebpf.ClassALU64:
		return e.checkAluFields(in)
	case ebpf.ClassLDX:
		// MEMSX is cpu v4: not in opcodeInTable.
		if in.Code&0xe0 != ebpf.ModeMEM || in.Immediate != 0 {
			e.log.printf("BPF_LDX uses reserved fields\n")
			return linuxerr.EINVAL
		}
		return nil
	case ebpf.ClassSTX:
		if in.Code&0xe0 == ebpf.ModeATOMIC {
			return nil
		}
		if in.Code&0xe0 != ebpf.ModeMEM || in.Immediate != 0 {
			e.log.printf("BPF_STX uses reserved fields\n")
			return linuxerr.EINVAL
		}
		return nil
	case ebpf.ClassST:
		if in.Code&0xe0 != ebpf.ModeMEM || src != 0 {
			e.log.printf("BPF_ST uses reserved fields\n")
			return linuxerr.EINVAL
		}
		return nil
	case ebpf.ClassJMP, ebpf.ClassJMP32:
		return e.checkJmpFields(in)
	case ebpf.ClassLD:
		mode := in.Code & 0xe0
		if mode == ebpf.ModeABS || mode == ebpf.ModeIND {
			if dst != 0 || in.Offset != 0 || in.Code&0x18 == ebpf.SizeDW ||
				(mode == ebpf.ModeABS && src != 0) {
				e.log.printf("BPF_LD_[ABS|IND] uses reserved fields\n")
				return linuxerr.EINVAL
			}
		} else if mode != ebpf.ModeIMM {
			e.log.printf("invalid BPF_LD mode\n")
			return linuxerr.EINVAL
		}
		return nil
	}
	e.log.printf("unknown insn class %d\n", in.Code&7)
	return linuxerr.EINVAL
}

// jmpOffset is bpf_jmp_offset: the offset of a jump (the immediate for the
// 32-bit JA).
func jmpOffset(in *linux.EBPFInstruction) int32 {
	if in.Code == ebpf.ClassJMP32|ebpf.OpJA {
		return in.Immediate
	}
	return int32(in.Offset)
}

// addSubprogs is add_subprogs for a program without functions: a call of a
// subprogram or a reference to one is not supported.
func (e *env) addSubprogs() error {
	for i := range e.raw {
		in := &e.raw[i]
		src := in.Registers >> 4
		pseudoCall := in.Code == ebpf.ClassJMP|ebpf.OpCALL && src == ebpf.PseudoCall
		pseudoFunc := in.Code == ebpf.ClassLD|ebpf.ModeIMM|ebpf.SizeDW && src == ebpf.PseudoFunc
		if pseudoCall || pseudoFunc {
			e.log.printf("bpf-to-bpf calls are not supported\n")
			return linuxerr.EINVAL
		}
		if in.Code == ebpf.ClassLD|ebpf.ModeIMM|ebpf.SizeDW {
			i++
		}
	}
	return nil
}

// checkSubprogs is check_subprogs for the one subprogram: jumps stay in the
// program and the last instruction is an exit or a jump.
func (e *env) checkSubprogs() error {
	n := len(e.raw)
	for i := 0; i < n; i++ {
		in := &e.raw[i]
		class := in.Code & 7
		if class == ebpf.ClassJMP || class == ebpf.ClassJMP32 {
			op := in.Code & 0xf0
			if op != ebpf.OpCALL && op != ebpf.OpEXIT {
				off := i + int(jmpOffset(in)) + 1
				if off < 0 || off >= n {
					e.log.printf("jump out of range from insn %d to %d\n", i, off)
					return linuxerr.EINVAL
				}
			}
		}
		if in.Code == ebpf.ClassJMP|ebpf.OpEXIT {
			e.exitIdx = i
		}
		if i == n-1 && in.Code != ebpf.ClassJMP|ebpf.OpEXIT &&
			in.Code != ebpf.ClassJMP32|ebpf.OpJA && in.Code != ebpf.ClassJMP|ebpf.OpJA {
			e.log.printf("last insn is not an exit or jmp\n")
			return linuxerr.EINVAL
		}
	}
	return nil
}

// usedMap returns the index in e.maps of m, adding it if new (__add_used_map).
func (e *env) usedMap(m maps.Map) int {
	for i, u := range e.maps {
		if u == m {
			return i
		}
	}
	e.maps = append(e.maps, m)
	return len(e.maps) - 1
}

// checkAndResolveInsns is check_and_resolve_insns: register numbers,
// LD_IMM64 forms and map references, the opcode table and the reserved
// fields. Map references go through Request.MapByFD, once per instruction.
func (e *env) checkAndResolveInsns() error {
	n := len(e.raw)
	e.mapIdx = make(map[int]uint16)
	for i := 0; i < n; i++ {
		in := &e.raw[i]
		src, dst := in.Registers>>4, in.Registers&0xf
		if dst >= ebpf.NumRegs {
			e.log.printf("R%d is invalid\n", dst)
			return linuxerr.EINVAL
		}
		if src >= ebpf.NumRegs {
			e.log.printf("R%d is invalid\n", src)
			return linuxerr.EINVAL
		}
		if in.Code == ebpf.ClassLD|ebpf.ModeIMM|ebpf.SizeDW {
			next := &e.raw[min(i+1, n-1)]
			if i == n-1 || next.Code != 0 || next.Registers != 0 || next.Offset != 0 {
				e.log.printf("invalid bpf_ld_imm64 insn\n")
				return linuxerr.EINVAL
			}
			if in.Offset != 0 {
				e.log.printf("BPF_LD_IMM64 uses reserved fields\n")
				return linuxerr.EINVAL
			}
			switch src {
			case 0:
				// A valid generic 64-bit immediate.
			case ebpf.PseudoBTFID:
				// check_pseudo_btf_id: needs the kernel's BTF.
				e.log.printf("kernel is missing BTF, make sure CONFIG_DEBUG_INFO_BTF=y is specified in Kconfig.\n")
				return linuxerr.EINVAL
			case ebpf.PseudoFunc:
				return linuxerr.EINVAL // rejected by addSubprogs
			case ebpf.PseudoMapValue, ebpf.PseudoMapIdxValue, ebpf.PseudoMapFD, ebpf.PseudoMapIdx:
				if (src == ebpf.PseudoMapFD || src == ebpf.PseudoMapIdx) && next.Immediate != 0 {
					e.log.printf("unrecognized bpf_ld_imm64 insn\n")
					return linuxerr.EINVAL
				}
				if src == ebpf.PseudoMapIdx || src == ebpf.PseudoMapIdxValue {
					// fd_array indices: no fd_array in this API (EPROTO as
					// "fd_idx without fd_array is invalid").
					e.log.printf("fd_idx without fd_array is invalid\n")
					return linuxerr.EPROTO
				}
				if err := e.resolveMap(i, in, next); err != nil {
					return err
				}
			default:
				e.log.printf("unrecognized bpf_ld_imm64 insn\n")
				return linuxerr.EINVAL
			}
			i++
			continue
		}
		// Basic sanity check before more work.
		if !opcodeInTable(in.Code) {
			e.log.printf("unknown opcode %02x\n", in.Code)
			return linuxerr.EINVAL
		}
		if err := e.checkInsnFields(in); err != nil {
			return err
		}
	}
	return nil
}

// resolveMap is the map part of check_and_resolve_insns for the pseudo map
// forms: add_used_map and, for MAP_VALUE, map_direct_value_addr.
func (e *env) resolveMap(i int, in, next *linux.EBPFInstruction) error {
	fd := in.Immediate
	m, err := e.req.MapByFD(fd)
	if err != nil {
		e.log.printf("fd %d is not pointing to valid bpf_map\n", fd)
		return err
	}
	e.mapIdx[i] = uint16(e.usedMap(m)) + 1
	if in.Registers>>4 == ebpf.PseudoMapValue {
		off := uint32(next.Immediate)
		spec := m.Spec()
		// array_map_direct_value_addr: ARRAY maps of one entry only. The
		// per-CPU array has it with a JIT that supports per-CPU insns;
		// the interpreter has no such value, hence not supported here.
		var derr error
		switch {
		case spec.Type == linux.BPF_MAP_TYPE_PERCPU_ARRAY:
			derr = linuxerr.EOPNOTSUPP
		case spec.Type != linux.BPF_MAP_TYPE_ARRAY:
			e.log.printf("no direct value access support for this map type\n")
			return linuxerr.EINVAL
		case spec.MaxEntries != 1:
			derr = errNOTSUPP
		case off >= spec.ValueSize:
			derr = linuxerr.EINVAL
		}
		if derr != nil {
			e.log.printf("invalid access to map value pointer, value_size=%d off=%d\n", spec.ValueSize, off)
			return derr
		}
	}
	return nil
}
