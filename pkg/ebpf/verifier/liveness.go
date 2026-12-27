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

// Register liveness: compute_insn_live_regs and bpf_compute_live_registers
// of kernel/bpf/liveness.c, bpf_frame_live_regs of
// include/linux/bpf_verifier.h, and bpf_hash_live_types of precision.c, all
// at Linux a79543c1, for one function without calls to other functions.
//
// Stack liveness is in stackmasks.go. Not ported: the 32-bit halves of the
// masks, and the landing pads of unwinds.

import (
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/helpers"
)

const (
	callerSavedRegs = 1<<6 - 1 // R0 to R5
	atomicFetch     = 0x01     // BPF_FETCH (include/uapi/linux/bpf.h)
	atomicCmpxchg   = 0xf1     // BPF_CMPXCHG, same
)

// computeInsnLiveRegs is compute_insn_live_regs: the registers that the insn
// at idx reads and writes.
func (e *env) computeInsnLiveRegs(idx int) (use, def uint16) {
	in := &e.raw[idx]
	class := in.Code & 7
	mode := in.Code & 0xe0
	dst := uint16(1) << (in.Registers & 0xf)
	src := uint16(1) << (in.Registers >> 4)
	const r0 = 1
	use = 0xffff
	switch class {
	case ebpf.ClassLD:
		switch mode {
		case ebpf.ModeIMM:
			if in.Code&0x18 == ebpf.SizeDW {
				def, use = dst, 0
			}
		case ebpf.ModeABS, ebpf.ModeIND:
			def = callerSavedRegs
			use = 1 << 6
			if mode == ebpf.ModeIND {
				use |= src
			}
		}
	case ebpf.ClassLDX:
		if mode == ebpf.ModeMEM || mode == ebpf.ModeMEMSX {
			def, use = dst, src
		}
	case ebpf.ClassST:
		if mode == ebpf.ModeMEM {
			use = dst
		}
	case ebpf.ClassSTX:
		switch mode {
		case ebpf.ModeMEM:
			use = dst | src
		case ebpf.ModeATOMIC:
			use = dst | src
			switch {
			case in.Immediate == atomicCmpxchg:
				use |= r0
				def = r0
			case in.Immediate&atomicFetch != 0:
				def = src
			}
		}
	case ebpf.ClassALU, ebpf.ClassALU64:
		def = dst
		switch in.Code & 0xf0 {
		case ebpf.OpEND:
			use = dst
		case ebpf.OpMOV:
			use = 0
			if in.Code&ebpf.SrcX != 0 {
				use = src
			}
		default:
			use = dst
			if in.Code&ebpf.SrcX != 0 {
				use |= src
			}
		}
	case ebpf.ClassJMP, ebpf.ClassJMP32:
		switch in.Code & 0xf0 {
		case ebpf.OpJA:
			use = 0
			if in.Code&ebpf.SrcX != 0 {
				use = dst
			}
		case ebpf.OpEXIT:
			use = r0
		case ebpf.OpCALL:
			def = callerSavedRegs
			use = def &^ r0
			// bpf_get_call_summary: a helper reads the registers of its
			// arguments. A helper that is not found is an error later.
			if in.Registers>>4 == 0 {
				if fn := helpers.Lookup(in.Immediate, e.req.Type, e.req.ExpectedAttach); fn != nil {
					n := 0
					for n < numArgRegs && fn.Args[n] != helpers.ArgUnused {
						n++
					}
					use = (1<<(n+1) - 1) &^ r0
				}
			}
		default:
			use = dst
			if in.Code&ebpf.SrcX != 0 {
				use |= src
			}
		}
	}
	return use, def
}

// computeLiveRegs is bpf_compute_live_registers: the registers that may be
// read before they are written, at the start of each insn.
func (e *env) computeLiveRegs() error {
	n := len(e.raw)
	use := make([]uint16, n)
	def := make([]uint16, n)
	for _, i := range e.postorder {
		use[i], def[i] = e.computeInsnLiveRegs(i)
	}
	// insn_aux_data[].use_regs and def_regs, for precision.go.
	e.useRegs, e.defRegs = use, def
	e.liveRegsBefore = make([]uint16, n)
	for changed := true; changed; {
		changed = false
		// Postorder visits the successors first.
		for _, i := range e.postorder {
			var out uint16
			for _, s := range e.insnSuccessors(i) {
				out |= e.liveRegsBefore[s]
			}
			in := out&^def[i] | use[i]
			if in != e.liveRegsBefore[i] {
				e.liveRegsBefore[i] = in
				changed = true
			}
		}
	}
	// unwind_frame() compares the states at the exit, which may be dead code.
	if e.exitIdx >= 0 {
		e.liveRegsBefore[e.exitIdx] |= 1
	}
	return e.computeStackMasks()
}

// frameInsnIdx is bpf_frame_insn_idx.
func frameInsnIdx(st *verifierState, frame uint32) int {
	if frame == st.curframe {
		return st.insnIdx
	}
	return st.frame[frame+1].callsite
}

// frameLiveRegs is bpf_frame_live_regs.
func (e *env) frameLiveRegs(st *verifierState, frame uint32) uint16 {
	return e.liveRegsBefore[frameInsnIdx(st, frame)]
}

// liveTypeSkipped: bpf_hash_live_types leaves out the scalars and the stack
// slots that hold no register.
func liveTypeSkipped(r *regState) bool { return r == nil || r.typ == scalarValue }

// liveTypeEqual is whether bpf_hash_live_types hashes the same for a and b:
// what it hashes is the type, the object, and for plain memory its size.
func (e *env) liveTypeEqual(a, b *regState) bool {
	if liveTypeSkipped(a) || liveTypeSkipped(b) {
		return liveTypeSkipped(a) && liveTypeSkipped(b)
	}
	if sa, sb := e.plainMemSize(a), e.plainMemSize(b); sa != 0 || sb != 0 {
		return sa == sb && a.id == b.id && typeFlag(a.typ) == typeFlag(b.typ)
	}
	arena := func(r *regState) bool { return typeIsPktPointer(r.typ) || baseType(r.typ) == ptrToArena }
	if arena(a) || arena(b) {
		if a.typ != b.typ {
			return false
		}
		left := func(r *regState) bool { return pktHasBytesLeft(r) && pktBytesLeft(r) > 0 }
		return !typeIsPktPointer(a.typ) || left(a) == left(b)
	}
	return regObjectEqual(a, b)
}

// liveTypesApart is the part of flow_find that adds bpf_hash_live_types to
// the hash: a join of two types or objects is unreadable, so states that have
// one in a live register or slot stay apart. Not ported: the budget after
// which a pass joins them anyway (live_types_over).
func (e *env) liveTypesApart(old, cur *verifierState) bool {
	if e.pathSensitive || (e.prec != nil && e.prec.liveTypesOver) {
		return false
	}
	for fr := uint32(0); fr <= old.curframe; fr++ {
		live := e.frameLiveRegs(old, fr)
		fa, fb := old.frame[fr], cur.frame[fr]
		for i := 0; i < ebpf.RegFP; i++ {
			if live&(1<<i) != 0 && !e.liveTypeEqual(&fa.regs[i], &fb.regs[i]) {
				return true
			}
		}
		for i := 0; i < len(fa.stack) || i < len(fb.stack); i++ {
			if !e.liveTypeEqual(slotReg(fa, i), slotReg(fb, i)) {
				return true
			}
		}
	}
	return false
}

// slotReg is the register that slot_value finds in a slot, nil if it has
// none (bytes only, or not allocated).
func slotReg(f *funcState, i int) *regState {
	if i < len(f.stack) && (f.stack[i].isSpilledReg() || f.stack[i].slotIsHeld()) {
		return &f.stack[i].spilled
	}
	return nil
}
