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

package netfilter

import (
	"testing"

	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/sentry/ebpfhooks"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func watchedProgram(reg *ebpf.Registry, freed *int) *ebpf.Program {
	p := &ebpf.Program{}
	p.Own(reg, [16]byte{}, 0, 0, false)
	p.SetVerified(nil, 0, nil, 0, func() { *freed++ })
	p.IncRef() // what the resolver hands the matcher
	return p
}

func newTestMatcher(prog *ebpf.Program) *bpfMatcher {
	m := &bpfMatcher{}
	m.prog.Replace(ebpf.NewProgList([]*ebpf.Program{prog}))
	prog.DecRef() // as unmarshal does: the list holds its own reference
	return m
}

// TestBPFMatcherReleasedWithItsRule checks that a rule dropping out of its
// table (replacement or stack close, both through Table.ReleaseMatchers)
// releases the program reference, and that a packet that still reaches the
// matcher does not match.
func TestBPFMatcherReleasedWithItsRule(t *testing.T) {
	reg := ebpf.NewRegistry()
	ebpfhooks.NewSandboxRunner(reg, nil, nil)
	var freed int
	m := newTestMatcher(watchedProgram(reg, &freed))
	table := stack.Table{Rules: []stack.Rule{{Matchers: []stack.Matcher{m}}}}

	// A run in progress holds the list.
	held := m.prog.Acquire()
	table.ReleaseMatchers()
	if freed != 0 {
		t.Fatal("program released while a run holds it")
	}
	if got, _ := m.Match(stack.Input, nil, "", ""); got {
		t.Error("a released matcher matches")
	}
	held.Release()
	if freed != 1 {
		t.Fatalf("program released %d times after the run ended, want 1", freed)
	}

	// Releasing again (a replaced table that is released again at stack
	// close) is harmless.
	table.ReleaseMatchers()
	if freed != 1 {
		t.Errorf("program released %d times, want 1", freed)
	}
}

// TestReleaseMatchersHelper checks stack.ReleaseMatchers, which the rule
// parsing failure paths use.
func TestReleaseMatchersHelper(t *testing.T) {
	reg := ebpf.NewRegistry()
	var freed int
	ms := []stack.Matcher{newTestMatcher(watchedProgram(reg, &freed)), newTestMatcher(watchedProgram(reg, &freed))}
	stack.ReleaseMatchers(ms)
	if freed != 2 {
		t.Errorf("released %d programs, want 2", freed)
	}
}
