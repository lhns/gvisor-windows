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

package selftest

import (
	"fmt"
	"strings"
)

// Exclusion reasons: the mechanical rules of testdata/selftests.txt, decided
// from the case alone, never from the verdict.
const (
	ReasonNotBuilt   = "not built"
	ReasonOversized  = "oversized"
	ReasonProgType   = "program type"
	ReasonNoPriv     = "no privileged expectation"
	ReasonProgFlags  = "prog flags"
	ReasonTestSkip   = "skipped by the test (arch, skip)"
	ReasonJITStack   = "jit or stack mode"
	ReasonBTF        = "btf dependent"
	ReasonMapType    = "map type"
	ReasonGlobalData = "global data"
	ReasonMapSpecial = "map special fields"
	ReasonHelper     = "helper id"
	ReasonTailCall   = "tail call"
	ReasonPseudoCall = "bpf-to-bpf call"
	ReasonKfunc      = "kfunc call"
	ReasonPseudoRef  = "pseudo func or btf id"
	ReasonCPUv4      = "cpu v4 opcode"
	ReasonMayGoto    = "may_goto"
	ReasonAtomic     = "atomic fetch/xchg/cmpxchg/logic/acquire/release"
)

// Program types of ADR 0079 (enum bpf_prog_type).
var progTypes = map[uint32]bool{
	1:  true, // SOCKET_FILTER
	2:  true, // KPROBE
	3:  true, // SCHED_CLS
	4:  true, // SCHED_ACT
	5:  true, // TRACEPOINT
	6:  true, // XDP
	8:  true, // CGROUP_SKB
	9:  true, // CGROUP_SOCK
	18: true, // CGROUP_SOCK_ADDR
	25: true, // CGROUP_SOCKOPT
}

// Map types of ADR 0079 (enum bpf_map_type).
var mapTypes = map[uint32]bool{
	1:  true, // HASH
	2:  true, // ARRAY
	5:  true, // PERCPU_HASH
	6:  true, // PERCPU_ARRAY
	25: true, // DEVMAP_HASH
	27: true, // RINGBUF
}

// Helpers a case may call: the 23 of the census plus the test-only set of
// selftests.txt (BPF_FUNC_* ids from include/uapi/linux/bpf.h).
var helperIDs = map[int32]bool{
	// census
	1: true, 2: true, 3: true, 5: true, 8: true,
	9: true, 10: true, 11: true,
	14: true, 15: true,
	23: true, 31: true, 39: true, 40: true, 43: true,
	45: true, 46: true, 47: true, 50: true, 68: true,
	125: true, 131: true, 132: true,
	// test-only: trace_printk, get_prandom_u32, skb_load_bytes, csum_diff,
	// probe_read_kernel, ringbuf_output, ringbuf_discard
	6: true, 7: true, 26: true, 28: true, 113: true, 130: true, 133: true,
}

const (
	progFlagStrictAlignment = 1 << 0
	progFlagAnyAlignment    = 1 << 1
	progFlagTestStateFreq   = 1 << 3

	// FuncTailCall is BPF_FUNC_tail_call.
	FuncTailCall = 12
)

// Prefilter returns the exclusion reason decided from the case content
// alone (everything but the comparison with the native verdict), or "".
func Prefilter(c Case) string {
	if len(c.Insns) == 0 {
		for _, f := range c.Features {
			if f == "oversized" {
				return ReasonOversized
			}
		}
		return ReasonNotBuilt
	}
	if !progTypes[c.ProgType] {
		return ReasonProgType
	}
	if c.Native.Verdict == "" {
		return ReasonNotBuilt
	}
	if c.Source != SourceMutant && c.Annotation == "" {
		return ReasonNoPriv
	}
	if c.ProgFlags&^(progFlagStrictAlignment|progFlagAnyAlignment|progFlagTestStateFreq) != 0 {
		return ReasonProgFlags
	}
	for _, f := range c.Features {
		switch {
		case strings.HasPrefix(f, "build_failed"):
			return ReasonNotBuilt
		case strings.HasPrefix(f, "skip"), f == "arch":
			return ReasonTestSkip
		case f == "jit", f == "stack":
			return ReasonJITStack
		case f == "btf", f == "linear_size", f == "func_info":
			return ReasonBTF
		}
	}
	for _, m := range c.Maps {
		switch {
		case m.Internal:
			return ReasonGlobalData
		case m.Special:
			return ReasonMapSpecial
		case !mapTypes[m.Type]:
			return ReasonMapType
		}
	}
	insns, err := Decode(c.Insns)
	if err != nil {
		return ReasonNotBuilt
	}
	reason := ""
	Slots(insns, func(_ int, in Insn) {
		if reason == "" {
			reason = insnReason(in)
		}
	})
	return reason
}

// insnReason is the exclusion an instruction implies, or "".
func insnReason(in Insn) string {
	class := in.Code & 7
	switch {
	case in.Code == CodeCall:
		switch in.Src {
		case PseudoCall:
			return ReasonPseudoCall
		case PseudoKfuncCall:
			return ReasonKfunc
		case 0:
			if in.Imm == FuncTailCall {
				return ReasonTailCall
			}
			if !helperIDs[in.Imm] {
				return ReasonHelper
			}
		}
	case in.IsLDImm64():
		switch in.Src {
		case PseudoBTFID:
			return ReasonPseudoRef
		case PseudoFunc:
			return ReasonPseudoRef
		}
	case class == ClassALU || class == ClassALU64:
		op := in.Code & 0xf0
		switch {
		case (op == OpDIV || op == OpMOD) && in.Off != 0:
			return ReasonCPUv4 // SDIV, SMOD
		case op == OpMOV && in.Off != 0:
			return ReasonCPUv4 // MOVSX
		case op == OpEND && class == ClassALU64:
			return ReasonCPUv4 // BSWAP
		}
	case class == ClassLDX && in.Code&0xe0 == ModeMEMSX:
		return ReasonCPUv4
	case class == ClassJMP32 && in.Code&0xf0 == OpJA:
		return ReasonCPUv4 // gotol
	case class == ClassJMP && in.Code&0xf0 == OpJCOND:
		return ReasonMayGoto
	case class == ClassSTX && in.Code&0xe0 == ModeATOMIC && in.Imm != 0:
		return ReasonAtomic
	}
	return ""
}

// Classify returns why a case is left out of the gate ("" when it is kept):
// the mechanical exclusions of selftests.txt. A case whose annotation the
// judge does not confirm is kept (the judge's verdict is the expectation)
// and listed by Disagreements.
func Classify(c Case) string { return Prefilter(c) }

// Disagreements lists the sources whose annotation differs from the judge.
func Disagreements(cases []Case) []Case {
	var out []Case
	for _, c := range cases {
		if c.Annotation != "" && c.Native.Verdict != "" && c.Annotation != c.Native.Verdict {
			out = append(out, c)
		}
	}
	return out
}

// Counts is the tally of a corpus.
type Counts struct {
	Total      int
	Excluded   map[string]int
	KeptAccept int
	KeptReject int
	ByFile     map[string]*FileCounts
	BySource   map[string]*FileCounts
}

// FileCounts is the tally of one source file (or one source).
type FileCounts struct {
	Total, Excluded, KeptAccept, KeptReject int
}

// Tally counts cases by Classify.
func Tally(cases []Case) Counts {
	c := Counts{
		Excluded: map[string]int{},
		ByFile:   map[string]*FileCounts{},
		BySource: map[string]*FileCounts{},
	}
	get := func(m map[string]*FileCounts, k string) *FileCounts {
		if m[k] == nil {
			m[k] = &FileCounts{}
		}
		return m[k]
	}
	for _, cs := range cases {
		file := cs.Source + "/" + cs.File
		if cs.Source == SourceMutant {
			file = "mutant/" + cs.Operator
		}
		fc, sc := get(c.ByFile, file), get(c.BySource, cs.Source)
		c.Total++
		fc.Total++
		sc.Total++
		if r := Classify(cs); r != "" {
			c.Excluded[r]++
			fc.Excluded++
			sc.Excluded++
			continue
		}
		if cs.Expect == Accept {
			c.KeptAccept++
			fc.KeptAccept++
			sc.KeptAccept++
		} else {
			c.KeptReject++
			fc.KeptReject++
			sc.KeptReject++
		}
	}
	return c
}

// String formats the tally as the tables of the corpus report.
func (c Counts) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "total %d, kept accept %d, kept reject %d\n", c.Total, c.KeptAccept, c.KeptReject)
	if c.KeptAccept > 0 {
		fmt.Fprintf(&b, "reject/accept %.2f\n", float64(c.KeptReject)/float64(c.KeptAccept))
	}
	b.WriteString("\nexcluded by reason\n")
	for _, k := range sortedKeys(c.Excluded) {
		fmt.Fprintf(&b, "  %-52s %5d\n", k, c.Excluded[k])
	}
	b.WriteString("\nby source\n")
	writeTable(&b, c.BySource)
	b.WriteString("\nby source file (mutants by operator)\n")
	writeTable(&b, c.ByFile)
	return b.String()
}

func writeTable(b *strings.Builder, m map[string]*FileCounts) {
	fmt.Fprintf(b, "  %-48s %6s %6s %6s %6s\n", "", "total", "excl", "accept", "reject")
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sortStrings(keys)
	for _, k := range keys {
		f := m[k]
		fmt.Fprintf(b, "  %-48s %6d %6d %6d %6d\n", k, f.Total, f.Excluded, f.KeptAccept, f.KeptReject)
	}
}

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sortStrings(keys)
	return keys
}
