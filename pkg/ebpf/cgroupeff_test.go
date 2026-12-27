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
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
)

func effIDs(ps []*Program) []int {
	var out []int
	for _, p := range ps {
		out = append(out, int(p.id))
	}
	return out
}

func effProg(id int) *Program { return &Program{id: BPFID(id)} }

func effSameIDs(got []*Program, want ...int) bool {
	g := effIDs(got)
	if len(g) != len(want) {
		return false
	}
	for i := range g {
		if g[i] != want[i] {
			return false
		}
	}
	return true
}

// TestEffectivePrograms covers compute_effective_progs: the cgroup's own
// programs come first, and an ancestor's programs only follow while every
// level up to it that holds programs allows multi.
func TestEffectivePrograms(t *testing.T) {
	const multi, override = linux.BPF_F_ALLOW_MULTI, linux.BPF_F_ALLOW_OVERRIDE
	for _, tc := range []struct {
		name  string
		chain []CgroupLevel // the cgroup first, the root last
		want  []int
	}{
		{"empty", []CgroupLevel{{}, {}}, nil},
		{"inherited from a flag 0 parent", []CgroupLevel{{}, {0, []*Program{effProg(1)}}}, []int{1}},
		{"own program hides an override parent", []CgroupLevel{{override, []*Program{effProg(2)}}, {override, []*Program{effProg(1)}}}, []int{2}},
		{"own program and a multi parent", []CgroupLevel{{multi, []*Program{effProg(3), effProg(4)}}, {multi, []*Program{effProg(1), effProg(2)}}}, []int{3, 4, 1, 2}},
		{"own multi, parent flag 0 is skipped", []CgroupLevel{{multi, []*Program{effProg(3)}}, {0, []*Program{effProg(1)}}}, []int{3}},
		{"grandparent through an empty level", []CgroupLevel{{}, {}, {multi, []*Program{effProg(1)}}}, []int{1}},
		{"empty child passes a non-multi parent's program, not the grandparent's", []CgroupLevel{{}, {override, []*Program{effProg(2)}}, {override, []*Program{effProg(1)}}}, []int{2}},
		{"multi at every level", []CgroupLevel{{multi, []*Program{effProg(3)}}, {multi, []*Program{effProg(2)}}, {multi, []*Program{effProg(1)}}}, []int{3, 2, 1}},
	} {
		if got := EffectivePrograms(tc.chain); !effSameIDs(got, tc.want...) {
			t.Errorf("%s: effective %v, want %v", tc.name, effIDs(got), tc.want)
		}
	}
}

func TestAttachCounters(t *testing.T) {
	r := NewRegistry()
	var calls []bool
	r.OnSkbAttachChange = func(attached bool) { calls = append(calls, attached) }

	if r.Attached(CGROUP_INET_EGRESS) || r.Attached(CGROUP_INET_SOCK_CREATE) {
		t.Fatal("something attached in a new registry")
	}
	r.AttachChange(CGROUP_INET_SOCK_CREATE, 1)
	if !r.Attached(CGROUP_INET_SOCK_CREATE) || len(calls) != 0 {
		t.Fatalf("non-skb attach: attached %v, calls %v", r.Attached(CGROUP_INET_SOCK_CREATE), calls)
	}
	// The skb callback fires on the 0 -> 1 and 1 -> 0 transitions of the
	// ingress+egress total only.
	r.AttachChange(CGROUP_INET_EGRESS, 1)
	r.AttachChange(CGROUP_INET_INGRESS, 1)
	r.AttachChange(CGROUP_INET_EGRESS, 1)
	if len(calls) != 1 || !calls[0] {
		t.Fatalf("after three skb attaches: calls %v, want [true]", calls)
	}
	r.AttachChange(CGROUP_INET_EGRESS, -2)
	if r.Attached(CGROUP_INET_EGRESS) || !r.Attached(CGROUP_INET_INGRESS) || len(calls) != 1 {
		t.Fatalf("egress gone, ingress left: calls %v", calls)
	}
	r.AttachChange(CGROUP_INET_INGRESS, -1)
	if len(calls) != 2 || calls[1] {
		t.Fatalf("after the last skb detach: calls %v, want [true false]", calls)
	}
	r.AttachChange(CGROUP_INET_SOCK_CREATE, -1)
	if r.Attached(CGROUP_INET_SOCK_CREATE) {
		t.Fatal("sock create still attached")
	}
}
