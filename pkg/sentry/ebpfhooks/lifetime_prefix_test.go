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

package ebpfhooks

// Evidence for the hookfix work (ebpf-hookfix-ff): the properties of
// android-ebpf-hookfix, written against the pre-fix API. They must fail here.

import (
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/ctx"
)

// prefixProg returns a runnable program holding one reference (the fd's),
// whose last release sets *freed.
func prefixProg(reg *ebpf.Registry, freed *bool) *ebpf.Program {
	p := program(linux.BPF_PROG_TYPE_CGROUP_SOCK, false,
		ctxld(2, 4, ctx.SockFamily, ctx.Scalar), mov64i(0, 1), exit())
	p.Own(reg, [linux.BPF_OBJ_NAME_LEN]byte{}, 0, 0, false)
	p.SetVerified(p.Code(), 0, nil, 0, func() { *freed = true })
	p.IncRef()
	return p
}

// midRunCtx calls hook before each program of a run, from inside the run.
type midRunCtx struct {
	*SockCtx
	hook func()
}

func (c *midRunCtx) BeforeProgram(code *ebpf.Code) { c.hook() }

// TestPrefixSocketFilterRunHoldsProgram: detaching or releasing a filter
// while a run is inside the program must not free the program.
func TestPrefixSocketFilterRunHoldsProgram(t *testing.T) {
	for name, drop := range map[string]func(*SocketFilter){
		"detach":  func(f *SocketFilter) { f.Detach() },
		"release": func(f *SocketFilter) { f.Release() },
	} {
		t.Run(name, func(t *testing.T) {
			reg := ebpf.NewRegistry()
			var freed bool
			p := prefixProg(reg, &freed)
			var f SocketFilter
			f.reg = reg
			reg.SocketFilterChange(1)
			p.IncRef() // as SocketFilter.Attach does
			f.prog.Store(p)
			p.DecRef() // the fd closes: the filter holds the only reference

			cx := &midRunCtx{SockCtx: &SockCtx{Family: linux.AF_INET}}
			cx.hook = func() {
				drop(&f)
				if freed {
					t.Error("the program was released while a run was inside it")
				}
			}
			f.Run(newTestRunner(), cx, 100, 0)
		})
	}
}

// replacingCgroup is a Cgroup whose effective array was published before the
// run; the test drops the attachments' references mid-run, as a detach or the
// removal of the cgroup does.
type replacingCgroup struct{ progs []*ebpf.Program }

func (c *replacingCgroup) EffectiveBPF(at ebpf.CgroupAttachType) []*ebpf.Program { return c.progs }

// TestPrefixCgroupRunHoldsPrograms: detaching a cgroup's programs while a run
// is between two of them must not free the one still to run.
func TestPrefixCgroupRunHoldsPrograms(t *testing.T) {
	reg := ebpf.NewRegistry()
	var freedA, freedB bool
	a, b := prefixProg(reg, &freedA), prefixProg(reg, &freedB)
	cg := &replacingCgroup{progs: []*ebpf.Program{a, b}}
	// The attachments hold the only references (the fds are closed).
	a.IncRef()
	b.IncRef()
	a.DecRef()
	b.DecRef()

	n := 0
	cx := &midRunCtx{SockCtx: &SockCtx{Family: linux.AF_INET}}
	cx.hook = func() {
		n++
		if n == 1 {
			a.DecRef() // detach / cgroup removal drops the attachments
			b.DecRef()
			return
		}
		if freedB {
			t.Error("a program still to run was released during the run")
		}
	}
	newTestRunner().RunCgroup(ebpf.CGROUP_INET_SOCK_CREATE, cg, cx, 0)
	if n != 2 {
		t.Errorf("%d programs ran, want 2", n)
	}
}

// TestPrefixCloneInheritsFilter: an accepted socket (SockState.Clone) has the
// listener's socket filter.
func TestPrefixCloneInheritsFilter(t *testing.T) {
	reg := ebpf.NewRegistry()
	var freed bool
	p := prefixProg(reg, &freed)
	listener := NewSockState(owner{1, 1}, 1000, nil, linux.AF_INET, 1, 6)
	listener.filter.reg = reg
	reg.SocketFilterChange(1)
	p.IncRef()
	listener.filter.prog.Store(p)
	p.DecRef()

	if !OwnerState(listener.Clone()).Filter().Attached() {
		t.Error("a cloned socket does not inherit the listener's filter")
	}
}
