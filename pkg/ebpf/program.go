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

import (
	"crypto/sha256"

	"gvisor.dev/gvisor/pkg/abi/linux"
)

// Own makes p an object of reg: it records what OBJ_GET_INFO_BY_FD reports
// and computes the tag. p keeps the one reference Validate gave it, and its
// ID (allocated from reg) is freed with the last reference. Call before p is
// shared.
func (p *Program) Own(reg *Registry, name [linux.BPF_OBJ_NAME_LEN]byte, loadTime int64, uid uint32, gplCompatible bool) {
	p.reg = reg
	p.name = name
	p.loadTime = loadTime
	p.uid = uid
	p.gpl = gplCompatible
	p.tag = ProgramTag(p.instructions)
}

// Publish makes p findable by ID (BPF_PROG_GET_FD_BY_ID), as bpf_prog_alloc_id
// does at the end of bpf_prog_load. Call after Own and SetVerified.
func (p *Program) Publish() {
	p.reg.addProg(p)
}

// IncRef takes a reference.
func (p *Program) IncRef() {
	p.refs.Add(1)
}

// tryIncRef takes a reference unless the last one is already gone.
func (p *Program) tryIncRef() bool {
	for {
		v := p.refs.Load()
		if v <= 0 {
			return false
		}
		if p.refs.CompareAndSwap(v, v+1) {
			return true
		}
	}
}

// DecRef drops a reference; the last one frees the program's ID.
func (p *Program) DecRef() {
	switch v := p.refs.Add(-1); {
	case v < 0 && p.reg == nil:
		// A program restored from a checkpoint: its references and registry
		// are not saved, so it is never counted or freed.
		p.refs.Store(0)
	case v < 0:
		panic("ebpf: program reference count below zero")
	case v == 0 && p.reg != nil:
		if p.releaseMaps != nil {
			p.releaseMaps()
		}
		p.reg.FreeProgID(uint32(p.id))
	}
}

// SetVerified records what a successful verification produced: the
// executable code, the processed-instruction count (bpf_prog_info's
// verified_insns), the IDs of the used maps (each once, in order of first
// use) and the program's expected attach type. releaseMaps drops the
// references the program holds on those maps; the last DecRef calls it. Call
// before p is shared, after Own.
func (p *Program) SetVerified(code *Code, processed uint32, mapIDs []uint32, expected linux.BPFAttachType, releaseMaps func()) {
	p.code = code
	p.verifiedInsns = processed
	p.mapIDs = mapIDs
	p.expectedAttach = expected
	p.releaseMaps = releaseMaps
}

// Code returns the verified program, or nil for a program that was not
// verified (CGROUP_DEVICE, which is stored and never run).
func (p *Program) Code() *Code { return p.code }

// VerifiedInsns returns the number of instructions the verifier processed.
func (p *Program) VerifiedInsns() uint32 { return p.verifiedInsns }

// MapIDs returns the IDs of the maps the program uses.
func (p *Program) MapIDs() []uint32 { return p.mapIDs }

// ExpectedAttach returns the expected_attach_type of the load.
func (p *Program) ExpectedAttach() linux.BPFAttachType { return p.expectedAttach }

// Name returns the program name (bpf_obj_name_cpy rules, NUL padded).
func (p *Program) Name() [linux.BPF_OBJ_NAME_LEN]byte { return p.name }

// LoadTime returns the load time in ns since boot.
func (p *Program) LoadTime() int64 { return p.loadTime }

// CreatedByUID returns the real UID of the loading task, in the root user
// namespace.
func (p *Program) CreatedByUID() uint32 { return p.uid }

// GPLCompatible reports whether the license string was GPL compatible.
func (p *Program) GPLCompatible() bool { return p.gpl }

// Tag returns the program tag.
func (p *Program) Tag() [linux.BPF_TAG_SIZE]byte { return p.tag }

// InstructionCount returns the number of instructions.
func (p *Program) InstructionCount() int { return len(p.instructions) }

// InstructionBytes returns the instructions in the layout of struct bpf_insn
// (little endian).
func (p *Program) InstructionBytes() []byte {
	return encodeInstructions(p.instructions, false)
}

const (
	bpfLDIMMDW        = 0x18 // BPF_LD | BPF_IMM | BPF_DW
	bpfPseudoMapFD    = 1
	bpfPseudoMapValue = 2
)

// encodeInstructions returns 8 bytes per instruction. With clearMapFD it
// zeroes the imm of the ld_imm64 instructions that carry map fds, as
// bpf_prog_calc_tag does.
func encodeInstructions(insns []linux.EBPFInstruction, clearMapFD bool) []byte {
	out := make([]byte, 0, len(insns)*linux.BPF_INSTRUCTION_SIZE)
	wasLdMap := false
	for _, in := range insns {
		imm := in.Immediate
		if clearMapFD {
			src := in.Registers >> 4
			switch {
			case !wasLdMap && in.Code == bpfLDIMMDW && (src == bpfPseudoMapFD || src == bpfPseudoMapValue):
				wasLdMap = true
				imm = 0
			case wasLdMap && in.Code == 0 && in.Registers == 0 && in.Offset == 0:
				wasLdMap = false
				imm = 0
			default:
				wasLdMap = false
			}
		}
		off := uint16(in.Offset)
		out = append(out, in.Code, in.Registers, byte(off), byte(off>>8),
			byte(imm), byte(imm>>8), byte(imm>>16), byte(imm>>24))
	}
	return out
}

// ProgramTag is bpf_prog_calc_tag (kernel/bpf/core.c, Linux a79543c1): the
// first BPF_TAG_SIZE bytes of the SHA-256 of the instructions with the map fds
// cleared, since those are unstable from user space.
func ProgramTag(insns []linux.EBPFInstruction) [linux.BPF_TAG_SIZE]byte {
	sum := sha256.Sum256(encodeInstructions(insns, true))
	var tag [linux.BPF_TAG_SIZE]byte
	copy(tag[:], sum[:])
	return tag
}
