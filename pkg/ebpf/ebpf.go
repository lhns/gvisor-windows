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

// Package ebpf provides tools for working with extended Berkely Packet Filter (eBPF) programs.
//
// gVisor currently does not support running eBPF programs.
package ebpf

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
)

// BPFID is a sequential, globally-unique (though unloaded
// programs' IDs are reused) ID for an eBPF program.
type BPFID uint32

// UnverifiedProgram represents an eBPF program provided by userspace that has not
// been validated.
//
// +stateify savable
type UnverifiedProgram struct {
	// instructions is a list of eBPF instructions.
	//
	// Immutable.
	instructions []linux.EBPFInstruction
}

// NewUnverifiedProgram creates an unverified eBPF program from a set of instructions.
func NewUnverifiedProgram(instructions []linux.EBPFInstruction) UnverifiedProgram {
	return UnverifiedProgram{
		instructions: instructions,
	}
}

// Program represents an eBPF program that has been validated.
//
// All fields of Program are immutable.
//
// +stateify savable
type Program struct {
	// instructions is a list of eBPF instructions.
	instructions []linux.EBPFInstruction

	// id is the program's ID.
	id BPFID

	// progType is the program's type.
	progType linux.BPFProgramType

	// The rest is set by Own and is not checkpointed.

	// reg owns the program's ID. Nil for a program restored from a
	// checkpoint (GET_FD_BY_ID finds no such program, ENOENT).
	reg *Registry `state:"nosave"`

	// refs counts the references of fds, pins and attachments; the last
	// DecRef frees the ID.
	refs atomicbitops.Int64 `state:"nosave"`

	name     [linux.BPF_OBJ_NAME_LEN]byte `state:"nosave"`
	loadTime int64                        `state:"nosave"`
	uid      uint32                       `state:"nosave"`
	gpl      bool                         `state:"nosave"`
	tag      [linux.BPF_TAG_SIZE]byte     `state:"nosave"`

	// Set by SetVerified for a program the verifier accepted; nil/zero for
	// the store-only CGROUP_DEVICE programs.
	code           *Code               `state:"nosave"`
	verifiedInsns  uint32              `state:"nosave"`
	mapIDs         []uint32            `state:"nosave"`
	releaseMaps    func()              `state:"nosave"`
	expectedAttach linux.BPFAttachType `state:"nosave"`
}

// ID returns the unique identifier for the eBPF program.
func (p *Program) ID() BPFID {
	return p.id
}

// ProgType returns the type of the eBPF program.
func (p *Program) ProgType() linux.BPFProgramType {
	return p.progType
}

// Validate validates an unverified eBPF program.
//
// Currently, no validation is performed, so the resulting program MUST not be run.
func (uprog *UnverifiedProgram) Validate(id BPFID, progType linux.BPFProgramType) (*Program, error) {
	prog := &Program{
		instructions: uprog.instructions,
		id:           id,
		progType:     progType,
	}
	prog.refs.Store(1)
	return prog, nil
}
