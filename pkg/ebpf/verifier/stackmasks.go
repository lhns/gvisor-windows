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

// What precision.c needs of liveness.c at Linux a79543c1: for each insn
// the stack slots it may read and may write (may_read_mask, may_write_mask),
// the slots that are live before it (live_stack_before) and the registers that
// are stack pointers (stack_ptrs).
//
// Stub (4c ports liveness.c): a forward analysis of one function that
// tracks which registers and stack slots hold frame pointer plus a constant
// (the arg_track of compute_subprog_args, without frames, offset lists and
// the callee summaries), and a backward liveness of the slots from that. A
// pointer that is not known is "top" and may touch every slot, so this
// errs toward more deps, never fewer.

import (
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/helpers"
)

const (
	fpNone = iota // not a stack pointer
	fpOff         // frame pointer plus off
	fpTop         // possibly a stack pointer, any offset
)

type fpArg struct {
	kind uint8
	off  int16
}

func fpJoin(a, b fpArg) fpArg {
	switch {
	case a == b:
		return a
	case a.kind == fpNone && b.kind == fpNone:
		return a
	}
	return fpArg{kind: fpTop}
}

type fpState struct {
	regs  [ebpf.NumRegs]fpArg
	slots [maxStackSlots]fpArg
}

// slotRange is the slots that an access of size bytes at fp+off touches.
func slotRange(off, size int) (lo, hi int, ok bool) {
	if off >= 0 || off < -stackLimit {
		return 0, 0, false
	}
	hi = (-off - 1) / regSize
	lo = max((-off-size)/regSize, 0)
	return lo, hi, true
}

func slotBits(lo, hi int) (m uint64) {
	for i := lo; i <= hi && i < maxStackSlots; i++ {
		m |= 1 << i
	}
	return m
}

const allSlots = ^uint64(0) >> (64 - maxStackSlots)

// stackEffect is what the insn at idx does with the stack, for the state in.
func (e *env) stackEffect(idx int, in *fpState) (out fpState, read, write, must uint64) {
	out = *in
	insn := &e.raw[idx]
	class := insn.Code & 7
	dst, src := insn.Registers&0xf, insn.Registers>>4
	derived := func(a fpArg) bool { return a.kind != fpNone }
	switch class {
	case ebpf.ClassALU, ebpf.ClassALU64:
		op := insn.Code & 0xf0
		isX := insn.Code&0x08 == ebpf.SrcX
		d := in.regs[dst]
		var s fpArg
		if isX {
			s = in.regs[src]
		}
		switch {
		case op == ebpf.OpMOV && class == ebpf.ClassALU64:
			if isX {
				out.regs[dst] = s
			} else {
				out.regs[dst] = fpArg{}
			}
		case class == ebpf.ClassALU64 && (op == ebpf.OpADD || op == ebpf.OpSUB) && !isX:
			switch d.kind {
			case fpOff:
				delta := int(insn.Immediate)
				if op == ebpf.OpSUB {
					delta = -delta
				}
				if n := int(d.off) + delta; n >= -1<<15 && n < 1<<15 {
					out.regs[dst] = fpArg{kind: fpOff, off: int16(n)}
				} else {
					out.regs[dst] = fpArg{kind: fpTop}
				}
			}
		case derived(d) || derived(s):
			out.regs[dst] = fpArg{kind: fpTop}
		default:
			out.regs[dst] = fpArg{}
		}
	case ebpf.ClassLDX:
		base := in.regs[src]
		size := sizeBytes(insn.Code)
		switch base.kind {
		case fpOff:
			res := fpArg{}
			if lo, hi, ok := slotRange(int(base.off)+int(insn.Offset), size); ok {
				read = slotBits(lo, hi)
				if size == regSize && lo == hi && (int(base.off)+int(insn.Offset))%regSize == 0 {
					res = in.slots[lo]
				}
			}
			out.regs[dst] = res
		case fpTop:
			read = allSlots
			out.regs[dst] = fpArg{kind: fpTop}
		default:
			out.regs[dst] = fpArg{}
		}
	case ebpf.ClassST, ebpf.ClassSTX:
		base := in.regs[dst]
		size := sizeBytes(insn.Code)
		var val fpArg
		atomic := class == ebpf.ClassSTX && insn.Code&0xe0 == ebpf.ModeATOMIC
		if class == ebpf.ClassSTX {
			val = in.regs[src]
		}
		switch base.kind {
		case fpOff:
			if lo, hi, ok := slotRange(int(base.off)+int(insn.Offset), size); ok {
				write = slotBits(lo, hi)
				if atomic {
					read = write
				}
				for i := lo; i <= hi; i++ {
					out.slots[i] = fpArg{}
				}
				if size == regSize && lo == hi && (int(base.off)+int(insn.Offset))%regSize == 0 {
					out.slots[lo] = val
					if !atomic {
						must = 1 << lo
					}
				}
			}
		case fpTop:
			write = allSlots
			if atomic {
				read = allSlots
			}
			for i := range out.slots {
				out.slots[i] = fpJoin(out.slots[i], val)
			}
		}
		if atomic {
			// A fetch or xchg gives the old value, in the source or in r0; the
			// verifier rejects them (EINVAL), the registers are unknown.
			out.regs[src] = fpArg{}
			out.regs[0] = fpArg{}
		}
	case ebpf.ClassLD:
		switch insn.Code & 0xe0 {
		case ebpf.ModeIMM:
			out.regs[dst] = fpArg{}
		default:
			for r := 0; r <= 5; r++ {
				out.regs[r] = fpArg{}
			}
		}
	case ebpf.ClassJMP, ebpf.ClassJMP32:
		if insn.Code&0xf0 != ebpf.OpCALL {
			break
		}
		proto := helpers.Lookup(insn.Immediate, e.req.Type, e.req.ExpectedAttach)
		for r := 1; r <= 5; r++ {
			a := in.regs[r]
			if a.kind == fpNone {
				continue
			}
			uninit := proto == nil || proto.Args[r-1] == helpers.ArgPtrToUninitMem
			if a.kind == fpTop {
				read = allSlots
				if uninit {
					write = allSlots
				}
				continue
			}
			// the size is not known: from the address to the top of the frame
			if _, hi, ok := slotRange(int(a.off), 1); ok {
				read |= slotBits(0, hi)
				if uninit {
					write |= slotBits(0, hi)
				}
			}
		}
		for i := 0; i < maxStackSlots; i++ {
			if write&(1<<i) != 0 {
				out.slots[i] = fpArg{}
			}
		}
		for r := 0; r <= 5; r++ {
			out.regs[r] = fpArg{}
		}
	}
	return out, read, write, must
}

// computeStackMasks computes e.mayRead, e.mayWrite, e.liveStack and
// e.stackPtrs.
func (e *env) computeStackMasks() {
	n := len(e.raw)
	e.mayRead = make([]uint64, n)
	e.mayWrite = make([]uint64, n)
	e.liveStack = make([]uint64, n)
	e.stackPtrs = make([]uint16, n)
	mustWrite := make([]uint64, n)
	in := make([]*fpState, n)
	entry := &fpState{}
	entry.regs[ebpf.RegFP] = fpArg{kind: fpOff}
	in[0] = entry
	work := []int{0}
	for len(work) > 0 {
		idx := work[len(work)-1]
		work = work[:len(work)-1]
		out, read, write, must := e.stackEffect(idx, in[idx])
		e.mayRead[idx], e.mayWrite[idx], mustWrite[idx] = read, write, must
		var ptrs uint16
		for r := 0; r < ebpf.NumRegs; r++ {
			if in[idx].regs[r].kind != fpNone {
				ptrs |= 1 << r
			}
		}
		e.stackPtrs[idx] = ptrs
		for _, s := range e.insnSuccessors(idx) {
			if s >= n {
				continue
			}
			if in[s] == nil {
				cp := out
				in[s] = &cp
				work = append(work, s)
				continue
			}
			changed := false
			for r := range in[s].regs {
				if j := fpJoin(in[s].regs[r], out.regs[r]); j != in[s].regs[r] {
					in[s].regs[r], changed = j, true
				}
			}
			for r := range in[s].slots {
				if j := fpJoin(in[s].slots[r], out.slots[r]); j != in[s].slots[r] {
					in[s].slots[r], changed = j, true
				}
			}
			if changed {
				work = append(work, s)
			}
		}
	}
	// live_stack_before: a backward analysis of the slots.
	for changed := true; changed; {
		changed = false
		for _, idx := range e.postorder {
			var after uint64
			for _, s := range e.insnSuccessors(idx) {
				if s < n {
					after |= e.liveStack[s]
				}
			}
			before := after&^mustWrite[idx] | e.mayRead[idx]
			if before != e.liveStack[idx] {
				e.liveStack[idx] = before
				changed = true
			}
		}
	}
}
