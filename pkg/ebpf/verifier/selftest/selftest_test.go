// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package selftest

import (
	"fmt"
	"os"
	"testing"
)

func TestClassifyRules(t *testing.T) {
	exit := Encode([]Insn{{Code: ClassALU64 | 0xb0, Dst: 0, Imm: 0}, {Code: ClassJMP | OpEXIT}})
	base := Case{ID: "x", ProgType: 1, Insns: exit, Annotation: Accept, Expect: Accept, Native: Native{Verdict: Accept}}
	if r := Classify(base); r != "" {
		t.Fatalf("plain program excluded: %q", r)
	}
	tests := []struct {
		name string
		edit func(c *Case)
		want string
	}{
		{"prog type", func(c *Case) { c.ProgType = 15 }, ReasonProgType},
		{"no expectation", func(c *Case) { c.Annotation = "" }, ReasonNoPriv},
		{"flags", func(c *Case) { c.ProgFlags = 1 << 2 }, ReasonProgFlags},
		{"state freq ok", func(c *Case) { c.ProgFlags = 1 << 3 }, ""},
		{"map type", func(c *Case) { c.Maps = []Map{{Type: 12}} }, ReasonMapType},
		{"ringbuf ok", func(c *Case) { c.Maps = []Map{{Type: 27}} }, ""},
		{"global data", func(c *Case) { c.Maps = []Map{{Type: 2, Internal: true}} }, ReasonGlobalData},
		{"tail call", func(c *Case) { c.Insns = Encode([]Insn{{Code: CodeCall, Imm: 12}}) }, ReasonTailCall},
		{"unknown helper", func(c *Case) { c.Insns = Encode([]Insn{{Code: CodeCall, Imm: 12345}}) }, ReasonHelper},
		{"test-only helper", func(c *Case) { c.Insns = Encode([]Insn{{Code: CodeCall, Imm: 7}}) }, ""},
		{"pseudo call", func(c *Case) { c.Insns = Encode([]Insn{{Code: CodeCall, Src: 1}}) }, ReasonPseudoCall},
		{"kfunc", func(c *Case) { c.Insns = Encode([]Insn{{Code: CodeCall, Src: 2}}) }, ReasonKfunc},
		{"movsx", func(c *Case) { c.Insns = Encode([]Insn{{Code: ClassALU64 | 0xb0 | 8, Off: 8}}) }, ReasonCPUv4},
		{"atomic fetch", func(c *Case) { c.Insns = Encode([]Insn{{Code: ClassSTX | ModeATOMIC | 0x18, Imm: 1}}) }, ReasonAtomic},
		{"atomic add", func(c *Case) { c.Insns = Encode([]Insn{{Code: ClassSTX | ModeATOMIC | 0x18}}) }, ""},
		{"second slot is data", func(c *Case) {
			c.Insns = Encode([]Insn{{Code: CodeLDImm64}, {Code: CodeCall, Imm: 12345}})
		}, ""},
		{"judge disagrees stays", func(c *Case) { c.Native.Verdict = Reject; c.Expect = Reject }, ""},
	}
	for _, tc := range tests {
		c := base
		tc.edit(&c)
		if got := Classify(c); got != tc.want {
			t.Errorf("%s: Classify = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestCorpus(t *testing.T) {
	cases, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, c := range cases {
		if c.ID == "" || ids[c.ID] {
			t.Errorf("empty or duplicate ID %q", c.ID)
		}
		ids[c.ID] = true
		switch c.Source {
		case SourceProgs, SourceVerifier:
			if c.Expect != c.Native.Verdict || (c.Expect != "" && c.ExpectSource != ExpectJudge) {
				t.Errorf("%s: expect source %q", c.ID, c.ExpectSource)
			}
		case SourceMutant:
			if c.Expect != Reject || c.ExpectSource != ExpectJudge || c.Native.Verdict != Reject ||
				c.Native.Errno == 0 || c.Parent == "" || c.Operator == "" {
				t.Errorf("%s: malformed mutant %+v", c.ID, c)
			}
		default:
			t.Errorf("%s: source %q", c.ID, c.Source)
		}
		if c.Expect != "" && c.Expect != Accept && c.Expect != Reject {
			t.Errorf("%s: expect %q", c.ID, c.Expect)
		}
		if c.Native.Verdict != "" && c.Native.Verdict != Accept && c.Native.Verdict != Reject {
			t.Errorf("%s: native verdict %q", c.ID, c.Native.Verdict)
		}
		insns, err := Decode(c.Insns)
		if err != nil {
			t.Errorf("%s: %v", c.ID, err)
			continue
		}
		if len(insns) > 0 && c.NInsns != len(insns) {
			t.Errorf("%s: ninsns %d, have %d", c.ID, c.NInsns, len(insns))
		}
		Slots(insns, func(i int, in Insn) {
			// An index outside Maps (the sentinel values) is a file descriptor that is not open.
			if in.IsMapLoad() && int(in.Imm) >= len(c.Maps) && in.Imm < 0x7ffffff0 {
				t.Errorf("%s: slot %d: map index %d of %d", c.ID, i, in.Imm, len(c.Maps))
			}
		})
		if c.Parent != "" && !ids[c.Parent] {
			// parents sort before their mutants
			t.Errorf("%s: parent %q missing", c.ID, c.Parent)
		}
	}
	counts := Tally(cases)
	fmt.Fprintln(os.Stderr, counts)
	t.Log("\n" + counts.String())
	if counts.KeptReject <= counts.KeptAccept {
		t.Errorf("kept reject %d <= kept accept %d", counts.KeptReject, counts.KeptAccept)
	}
}
