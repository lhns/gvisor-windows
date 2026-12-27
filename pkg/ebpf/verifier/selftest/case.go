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

// Package selftest loads the verifier test corpus of ADR 0079 milestone 2
// (pkg/ebpf/verifier/testdata/cases.jsonl.gz) and classifies it. The corpus
// is generated in CI by test/ebpf-selftests from the Linux selftests at
// a79543c1 (see selftests.txt) and from mutations of them, with the verdict
// of the native kernel recorded for every case. It is test support: it
// imports nothing from the Sentry.
package selftest

import (
	"encoding/binary"
	"fmt"
)

// Sources of a case.
const (
	SourceProgs    = "progs"    // tools/testing/selftests/bpf/progs/verifier_*.c
	SourceVerifier = "verifier" // tools/testing/selftests/bpf/verifier/*.c
	SourceMutant   = "mutant"   // one fault applied to an accepted case
)

// Verdicts.
const (
	Accept = "accept"
	Reject = "reject"
)

// ExpectJudge is the source of every expected verdict: the a79543c1 kernel
// booted in CI (ADR 0080), loading the program as privileged.
const ExpectJudge = "judge"

// Map is a map a program refers to, as the kernel reports it after creation.
type Map struct {
	Type       uint32 `json:"type"`
	KeySize    uint32 `json:"key_size"`
	ValueSize  uint32 `json:"value_size"`
	MaxEntries uint32 `json:"max_entries"`
	Flags      uint32 `json:"flags"`
	Name       string `json:"name,omitempty"`

	// Internal is a libbpf global-data map (.bss, .data, .rodata, kconfig).
	Internal bool `json:"internal,omitempty"`

	// Special is a map whose value type has BTF special fields (spin lock,
	// timer, kptr, list/rb-tree heads...).
	Special bool `json:"special,omitempty"`
}

// Native is what the judge kernel (Linux a79543c1 under KVM) did with the
// program loaded as privileged, log level 0.
type Native struct {
	Verdict string `json:"verdict"`
	Errno   int    `json:"errno,omitempty"`

	// Msg is the last line of the verifier log of a rejected load (for
	// humans; never compared).
	Msg string `json:"msg,omitempty"`
}

// Run is one test run of an accepted program (bpf_prog_test_run): the packet
// or context data in and the return value expected.
type Run struct {
	Retval int32 `json:"retval"`

	// Any is a wildcard return value (POINTER_VALUE in the selftests).
	Any  bool   `json:"any,omitempty"`
	Data []byte `json:"data,omitempty"`
}

// Case is one program with its expected and native verdict.
type Case struct {
	// ID is unique: "<source>/<file>:<name>" with "#n" appended for repeated
	// names of a raw table, "mutant/<parent ID>@<operator>#n" for mutants.
	ID          string `json:"id"`
	Source      string `json:"source"`
	File        string `json:"file,omitempty"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`

	ProgType       uint32 `json:"prog_type"`
	ExpectedAttach uint32 `json:"expected_attach,omitempty"`

	// ProgFlags are the prog_flags the test asks for (not the ones the
	// selftest runners add on their own); the native load uses exactly these.
	ProgFlags uint32 `json:"prog_flags,omitempty"`

	// Insns is the program as 8-byte little-endian slots, with the
	// map-loading LD_IMM64 immediates (src_reg BPF_PSEUDO_MAP_FD and
	// BPF_PSEUDO_MAP_VALUE) rewritten to an index into Maps. An index
	// outside Maps stands for a file descriptor that is not open (EBADF).
	// Empty when the program was not built or is oversized (see Features).
	Insns  []byte `json:"insns,omitempty"`
	NInsns int    `json:"ninsns,omitempty"` // slots, also when Insns is empty
	Maps   []Map  `json:"maps,omitempty"`

	// Annotation is the privileged verdict the source itself asks for
	// (__success/__failure, .result), "" when it has none (only
	// unprivileged expectations) and for mutants.
	Annotation string `json:"annotation,omitempty"`

	// Expect is the verdict the Go verifier must give: the judge's
	// (ExpectSource is ExpectJudge); Native is its full record. Expect differs
	// from Annotation only where the judge disagrees with the source, which
	// the corpus report lists.
	Expect       string `json:"expect,omitempty"`
	ExpectSource string `json:"expect_source,omitempty"`
	Native       Native `json:"native"`

	// Runs is the test run the source asks for (progs: __retval; tables:
	// .retval/.runs), for the interpreter later.
	Runs []Run `json:"runs,omitempty"`

	// Features are facts the dumper found that Classify uses: "skip:<why>",
	// "arch", "jit", "stack", "btf", "linear_size", "func_info",
	// "fill_helper", "build_failed:<why>", "oversized"...
	Features []string `json:"features,omitempty"`

	// Parent and Operator are set for mutants.
	Parent   string `json:"parent,omitempty"`
	Operator string `json:"operator,omitempty"`
}

// Insn is one decoded instruction slot.
type Insn struct {
	Code uint8
	Dst  uint8
	Src  uint8
	Off  int16
	Imm  int32
}

// Decode splits raw slots.
func Decode(b []byte) ([]Insn, error) {
	if len(b)%8 != 0 {
		return nil, fmt.Errorf("instruction bytes: length %d is not a multiple of 8", len(b))
	}
	out := make([]Insn, len(b)/8)
	for i := range out {
		s := b[i*8 : i*8+8]
		out[i] = Insn{
			Code: s[0],
			Dst:  s[1] & 0xf,
			Src:  s[1] >> 4,
			Off:  int16(binary.LittleEndian.Uint16(s[2:])),
			Imm:  int32(binary.LittleEndian.Uint32(s[4:])),
		}
	}
	return out, nil
}

// Encode is the inverse of Decode. Dst and Src are masked to 4 bits.
func Encode(insns []Insn) []byte {
	b := make([]byte, len(insns)*8)
	for i, in := range insns {
		s := b[i*8:]
		s[0] = in.Code
		s[1] = in.Dst&0xf | in.Src<<4
		binary.LittleEndian.PutUint16(s[2:], uint16(in.Off))
		binary.LittleEndian.PutUint32(s[4:], uint32(in.Imm))
	}
	return b
}

// Opcode fields (include/uapi/linux/bpf_common.h, bpf.h at Linux a79543c1).
const (
	ClassLD    = 0x00
	ClassLDX   = 0x01
	ClassST    = 0x02
	ClassSTX   = 0x03
	ClassALU   = 0x04
	ClassJMP   = 0x05
	ClassJMP32 = 0x06
	ClassALU64 = 0x07

	ModeIMM    = 0x00
	ModeMEMSX  = 0x80
	ModeATOMIC = 0xc0

	OpDIV   = 0x30
	OpMOD   = 0x90
	OpMOV   = 0xb0
	OpEND   = 0xd0
	OpJA    = 0x00
	OpCALL  = 0x80
	OpEXIT  = 0x90
	OpJCOND = 0xe0

	CodeLDImm64 = 0x18 // BPF_LD | BPF_DW | BPF_IMM
	CodeCall    = 0x85 // BPF_JMP | BPF_CALL

	PseudoMapFD    = 1
	PseudoMapValue = 2
	PseudoBTFID    = 3
	PseudoFunc     = 4

	PseudoCall      = 1
	PseudoKfuncCall = 2
)

// IsLDImm64 reports whether the slot starts a two-slot LD_IMM64.
func (in Insn) IsLDImm64() bool { return in.Code == CodeLDImm64 }

// IsMapLoad reports whether the slot is an LD_IMM64 of a map pointer or map
// value (immediate = map index in a Case).
func (in Insn) IsMapLoad() bool {
	return in.IsLDImm64() && (in.Src == PseudoMapFD || in.Src == PseudoMapValue)
}

// Slots calls f for every instruction that starts a slot sequence: the second
// slot of an LD_IMM64 is skipped (it is data, not an opcode). i is the slot
// index.
func Slots(insns []Insn, f func(i int, in Insn)) {
	for i := 0; i < len(insns); i++ {
		f(i, insns[i])
		if insns[i].IsLDImm64() {
			i++
		}
	}
}
