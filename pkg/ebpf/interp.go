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

package ebpf

// The interpreter of ADR 0079 milestone 2. It follows ___bpf_prog_run in
// kernel/bpf/core.c at Linux a79543c1 (ALU, JMP, memory and call semantics)
// and the LD_ABS/LD_IND lowering of bpf_gen_ld_abs and
// bpf_skb_load_helper_* in net/core/filter.c.
//
// It does not trust the verifier for memory safety. A register is a value
// plus a kind and a region index; every load and store resolves the base
// register's tag against the run's region table and checks bounds and
// permission before touching memory. Whatever the verifier should have
// excluded ends the run with a *Defect. The regions of a run are:
//
//	0 the 512-byte stack (read-write),
//	1 the context (reached only through Aux.CtxField and Context.Load/Store),
//	2 the packet's linear head (read-only unless Code.PacketWrite),
//	3.. map values and ringbuf records that helpers hand out.
//
// Pointers spilled to the stack keep their tag per 8-byte slot; any other
// write to a slot clears it. A pointer used as data becomes a synthetic
// scalar (see synth).

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/ebpf/ctx"
	"gvisor.dev/gvisor/pkg/ebpf/helpers"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
	"gvisor.dev/gvisor/pkg/log"
)

// MaxRunInsns is the per-run budget of executed instructions; a run that
// exceeds it is aborted as a defect.
const MaxRunInsns = 1_000_000

var (
	// ErrDefect is matched (errors.Is) by every *Defect: the run was aborted
	// because of something the verifier should have excluded, or because it
	// ran out of budget. The hook takes the program's deny verdict.
	ErrDefect = errors.New("ebpf: program defect")

	// ErrCtxStoreRefused is returned when Context.Store refused a value: the
	// hook turns it into Linux's error for that store. It is not a defect.
	ErrCtxStoreRefused = errors.New("ebpf: context store refused")
)

// Defect describes an aborted run.
type Defect struct {
	PC     int // the instruction slot, or -1
	Reason string
}

// Error implements error.
func (d *Defect) Error() string {
	return fmt.Sprintf("ebpf: program defect at insn %d: %s", d.PC, d.Reason)
}

// Unwrap makes errors.Is(d, ErrDefect) true.
func (d *Defect) Unwrap() error { return ErrDefect }

// defects counts aborted runs (the Sentry exposes it as a metric; pkg/ebpf
// does not import pkg/sentry).
var defects atomic.Uint64

// DefectCount returns how many runs have been aborted as defects.
func DefectCount() uint64 { return defects.Load() }

// noteDefect counts a defect and warns once per program.
func noteDefect(c *Code, d *Defect) {
	defects.Add(1)
	if c.defectLogged.CompareAndSwap(false, true) {
		log.Warningf("ebpf: program of type %d aborted: %v (further defects of this program are counted, not logged)", c.Type, d)
	}
}

// PacketLoader is implemented by the Context of program types that may use
// LD_ABS and LD_IND (socket filter, cgroup skb). LoadPacket copies
// len(buf) bytes (1, 2 or 4) at off as bpf_skb_load_helper_* does: off >= 0
// is relative to skb->data, and it may reach into the non-linear part; the
// negative offsets SKF_NET_OFF and SKF_LL_OFF (-0x100000, -0x200000) and
// above are relative to the network and mac headers. It returns false when
// the bytes are not there, which ends the run with a return value of 0. A
// Context without it gets the linear Packet() with off >= 0 only.
type PacketLoader interface {
	LoadPacket(off int32, buf []byte) bool
}

// Run runs c on the context cx and returns R0. cx may be nil for programs
// that never touch the context or the packet. cpus gives the virtual-CPU
// slot (Env.CPU, per-CPU maps); nil means slot 0. The error is a *Defect
// (errors.Is ErrDefect) or ErrCtxStoreRefused. Run does not allocate in
// steady state and is safe for concurrent use.
func Run(c *Code, cx ctx.Context, cpus *CPUSlots) (uint64, error) {
	ret, _, err := run(c, cx, cpus, true)
	return ret, err
}

// Region permissions.
const (
	permR  = 1
	permW  = 2
	permRW = permR | permW
)

// Fixed region indices.
const (
	regionStack  = 0
	regionCtx    = 1
	regionPacket = 2
	firstDynamic = 3

	maxRegions = 1<<16 - 1
)

// region is one object a pointer can address. A ringbuf record's perm drops
// to 0 when it is released, so every access fails its permission check.
type region struct {
	kind ctx.Kind
	perm uint8
	mem  []byte // stack, packet, map value
	rb   maps.Ringbuf
	rec  maps.RingbufRecord
}

type slotTag struct {
	kind   ctx.Kind
	region uint16
}

// runState is the state of one run, pooled.
type runState struct {
	regs [16]reg // 0..10 are the eBPF registers; the rest only absorb bad operands

	stack   [StackSize]byte
	spilled uint64 // bit i: stack slot i holds a spilled pointer, tagged in stag[i]
	stag    [StackSize / 8]slotTag

	regions []region
	code    *Code
	cx      ctx.Context
	loader  PacketLoader
	cpu     int

	callPerm     uint8  // permissions of the map values the current helper returns
	outstanding  int    // reserved ringbuf records not yet released
	pending      string // a defect noticed inside a helper call
	storeRefused bool

	tmp [8]byte
}

var statePool = sync.Pool{New: func() any {
	return &runState{regions: make([]region, 0, 16)}
}}

func run(c *Code, cx ctx.Context, cpus *CPUSlots, recoverPanics bool) (ret uint64, executed int, err error) {
	s := statePool.Get().(*runState)
	var slot int
	var shared bool
	if cpus != nil {
		slot, shared = cpus.acquire()
	}
	s.init(c, cx, slot)
	if recoverPanics {
		ret, executed, err = s.execRecover()
	} else {
		ret, executed, err = s.exec()
	}
	if s.outstanding > 0 {
		// The verifier should have prevented this; discard the records so
		// the ring does not wedge.
		s.discardOutstanding()
		if err == nil {
			err = &Defect{PC: -1, Reason: "ringbuf reservation not released at exit"}
		}
	}
	if cpus != nil {
		cpus.release(slot, shared)
	}
	s.reset()
	if d, ok := err.(*Defect); ok {
		noteDefect(c, d)
	}
	return ret, executed, err
}

func (s *runState) init(c *Code, cx ctx.Context, cpu int) {
	s.code, s.cx, s.cpu = c, cx, cpu
	s.regs = [16]reg{}
	s.regs[1] = reg{kind: ctx.CtxPtr, region: regionCtx}
	s.regs[RegFP] = reg{v: StackSize, kind: ctx.Stack, region: regionStack}
	clear(s.stack[:])
	s.spilled = 0
	s.outstanding = 0
	s.pending = ""
	s.storeRefused = false

	var pkt []byte
	perm := uint8(permR)
	if c.PacketWrite {
		perm |= permW
	}
	if cx != nil {
		pkt = cx.Packet()
		s.loader, _ = cx.(PacketLoader)
	}
	s.regions = append(s.regions[:0],
		region{kind: ctx.Stack, perm: permRW, mem: s.stack[:]},
		region{kind: ctx.CtxPtr},
		region{kind: ctx.Packet, perm: perm, mem: pkt})
}

// reset drops what the run referenced and returns the state to the pool.
func (s *runState) reset() {
	clear(s.regions)
	s.code, s.cx, s.loader = nil, nil, nil
	if cap(s.regions) > 1024 {
		return // a run that made many regions: don't keep its table
	}
	s.regions = s.regions[:0]
	statePool.Put(s)
}

func (s *runState) discardOutstanding() {
	for i := firstDynamic; i < len(s.regions); i++ {
		r := &s.regions[i]
		if r.kind == ctx.RingbufRecord && r.perm != 0 {
			r.rb.Submit(r.rec, true, 0)
			r.perm = 0
		}
	}
	s.outstanding = 0
}

// execRecover is the safety net: a panic is a bug in the interpreter, and is
// turned into a defect so it cannot take the Sentry down. The fuzz target
// runs exec directly so that it sees panics.
func (s *runState) execRecover() (ret uint64, executed int, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = &Defect{PC: -1, Reason: fmt.Sprintf("interpreter panic: %v", r)}
		}
	}()
	return s.exec()
}

var sizeOf = [4]uint64{4, 2, 1, 8} // indexed by (op >> 3) & 3: W, H, B, DW

// exec is the instruction loop.
func (s *runState) exec() (ret uint64, executed int, err error) {
	insns := s.code.Insns
	regs := &s.regs
	budget := MaxRunInsns
	pc := 0
	msg := ""

loop:
	for {
		if budget == 0 {
			msg = "instruction budget exhausted"
			break loop
		}
		budget--
		if uint(pc) >= uint(len(insns)) {
			msg = "jump or fall-through out of the program"
			break loop
		}
		in := &insns[pc]
		if !in.Aux.Seen || in.Pad {
			msg = "instruction the verifier did not reach"
			break loop
		}

		switch class := in.Op & 7; class {
		case ClassALU64, ClassALU:
			if in.Dst&15 == RegFP {
				msg = "write to the frame pointer"
				break loop
			}
			if in.Off != 0 {
				// cpu v4: MOVSX, SDIV/SMOD, high-half MUL (ADR 0079).
				msg = "ALU instruction with an offset (cpu v4)"
				break loop
			}
			d := &regs[in.Dst&15]
			is64 := class == ClassALU64
			op := in.Op & 0xf0

			if op == OpEND {
				if is64 {
					msg = "64-bit byte swap"
					break loop
				}
				v, ok := endianConv(synth(*d), in.Imm, in.Op&SrcX != 0)
				if !ok {
					msg = "byte swap of an unsupported width"
					break loop
				}
				*d = reg{v: v}
				break
			}

			var sv reg
			if in.Op&SrcX != 0 {
				sv = regs[in.Src&15]
			} else {
				sv = reg{v: uint64(int64(in.Imm))}
			}
			if op == OpMOV {
				if is64 {
					*d = sv
				} else {
					*d = reg{v: uint64(uint32(synth(sv)))}
				}
				break
			}
			if op == OpNEG {
				sv = reg{}
			}

			switch {
			case sv.kind == ctx.Scalar && (d.kind == ctx.Scalar || (is64 && (op == OpADD || op == OpSUB))):
				// Scalar op scalar; or pointer +/- scalar, which keeps the tag.
				v, ok := aluOp(op, is64, d.v, sv.v)
				if !ok {
					msg = "unknown ALU operation"
					break loop
				}
				d.v = v
			case is64 && op == OpADD && d.kind == ctx.Scalar:
				// scalar + pointer
				d.v += sv.v
				d.kind, d.region = sv.kind, sv.region
			case is64 && op == OpSUB && samePtrRegion(*d, sv):
				*d = reg{v: d.v - sv.v}
			default:
				// Any other use of a pointer makes it a synthetic scalar.
				v, ok := aluOp(op, is64, synth(*d), synth(sv))
				if !ok {
					msg = "unknown ALU operation"
					break loop
				}
				*d = reg{v: v}
			}

		case ClassJMP, ClassJMP32:
			is32 := class == ClassJMP32
			op := in.Op & 0xf0
			switch op {
			case OpJA:
				if is32 {
					msg = "32-bit offset jump"
					break loop
				}
				pc += int(in.Off)
			case OpEXIT:
				if is32 {
					msg = "JMP32 exit"
					break loop
				}
				if regs[0].kind != ctx.Scalar {
					msg = "pointer returned in R0"
					break loop
				}
				ret = regs[0].v
				break loop
			case OpCALL:
				if is32 || in.Src != 0 {
					msg = "pseudo or 32-bit call"
					break loop
				}
				h := in.Aux.Helper
				if h == nil || h.Run == nil {
					msg = "call of a helper without a body"
					break loop
				}
				if m := s.callHelper(h); m != "" {
					msg = m
					break loop
				}
			case OpJEQ, OpJNE, OpJGT, OpJGE, OpJLT, OpJLE, OpJSET, OpJSGT, OpJSGE, OpJSLT, OpJSLE:
				a := regs[in.Dst&15]
				var b reg
				if in.Op&SrcX != 0 {
					b = regs[in.Src&15]
				} else {
					b = reg{v: uint64(int64(in.Imm))}
				}
				av, bv := a.v, b.v
				if a.kind|b.kind != ctx.Scalar && !samePtrRegion(a, b) {
					av, bv = synth(a), synth(b)
				}
				if cond(op, is32, av, bv) {
					pc += int(in.Off)
				}
			default:
				msg = "unknown jump operation"
				break loop
			}

		case ClassLD:
			switch in.Op & 0xe0 {
			case ModeIMM:
				if in.Op != ClassLD|ModeIMM|SizeDW {
					msg = "unknown LD operation"
					break loop
				}
				if m := s.ldImm64(in, pc); m != "" {
					msg = m
					break loop
				}
				pc++ // the second slot
			case ModeABS, ModeIND:
				end, m := s.ldAbs(in)
				if m != "" {
					msg = m
					break loop
				}
				if end {
					// Out of bounds: a legal end of the run with 0.
					ret = 0
					break loop
				}
			default:
				msg = "unknown LD operation"
				break loop
			}

		case ClassLDX:
			if in.Op&0xe0 != ModeMEM {
				msg = "unsupported load mode"
				break loop
			}
			if m := s.ldx(in); m != "" {
				msg = m
				break loop
			}

		case ClassST:
			if in.Op&0xe0 != ModeMEM {
				msg = "unsupported store mode"
				break loop
			}
			if m := s.store(in, reg{v: uint64(int64(in.Imm))}); m != "" {
				msg = m
				break loop
			}

		case ClassSTX:
			switch in.Op & 0xe0 {
			case ModeMEM:
				if m := s.store(in, regs[in.Src&15]); m != "" {
					msg = m
					break loop
				}
			case ModeATOMIC:
				if m := s.atomicAdd(in); m != "" {
					msg = m
					break loop
				}
			default:
				msg = "unsupported store mode"
				break loop
			}
		}
		pc++
	}

	executed = MaxRunInsns - budget
	switch {
	case s.storeRefused:
		return 0, executed, ErrCtxStoreRefused
	case msg != "":
		return 0, executed, &Defect{PC: pc, Reason: msg}
	}
	return ret, executed, nil
}

// callHelper runs a helper (Aux.Helper) on R1-R5 and puts its result in R0;
// R1-R5 are scalar 0 afterwards (Linux leaves them undefined).
func (s *runState) callHelper(h *helpers.Proto) string {
	regs := &s.regs
	var args [5]helpers.Value
	for i := range args {
		r := regs[i+1]
		args[i] = helpers.Value{Val: r.v, Kind: r.kind, Region: r.region}
	}
	// Map values the helper returns get the permissions of the map argument.
	s.callPerm = permRW
	if r1 := regs[1]; r1.kind == ctx.MapPtr && int(r1.region) < len(s.code.Maps) {
		s.callPerm = mapPerm(s.code.Maps[r1.region].Flags())
	}

	ret, ok := h.Run(s, args)
	if s.pending != "" {
		return s.pending
	}
	if s.storeRefused {
		return "context store refused in a helper"
	}
	if !ok {
		return "helper " + h.Name + " failed a run-time check"
	}
	switch ret.Kind {
	case ctx.Scalar:
		regs[0] = reg{v: ret.Val}
	case ctx.MapValue, ctx.RingbufRecord:
		if int(ret.Region) < firstDynamic || int(ret.Region) >= len(s.regions) || s.regions[ret.Region].kind != ret.Kind {
			return "helper returned a pointer into no region"
		}
		regs[0] = reg{v: ret.Val, kind: ret.Kind, region: ret.Region}
	default:
		return "helper returned a pointer of an unexpected kind"
	}
	for i := 1; i <= 5; i++ {
		regs[i] = reg{}
	}
	if s.cx != nil {
		// Helpers that change packet data may have changed the head.
		s.regions[regionPacket].mem = s.cx.Packet()
	}
	return ""
}
