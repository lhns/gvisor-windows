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

package cgroup2fs

import (
	"sync"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
)

type bpfTree struct {
	fs  *filesystem
	reg *ebpf.Registry
}

func newBPFTree() *bpfTree {
	reg := ebpf.NewRegistry()
	return &bpfTree{fs: &filesystem{bpfReg: reg}, reg: reg}
}

func (tr *bpfTree) root() *cgroup {
	return &cgroup{fs: tr.fs, children: make(map[*cgroup]struct{})}
}

// child creates a cgroup as newCgroupLocked does for the BPF state.
func (tr *bpfTree) child(p *cgroup) *cgroup {
	c := &cgroup{fs: tr.fs, parent: p, level: p.level + 1, children: make(map[*cgroup]struct{})}
	tr.fs.treeMu.Lock()
	p.children[c] = struct{}{}
	c.inheritBPF()
	tr.fs.treeMu.Unlock()
	return c
}

// attach is what BPF_PROG_ATTACH does to the slot, as sys_ebpf.go does it.
func (tr *bpfTree) attach(c *cgroup, at ebpf.CgroupAttachType, p *ebpf.Program, flags uint32) {
	err := c.WriteBPF(func(b *kernel.Cgroup2BPF, _ []*kernel.Cgroup2BPF) error {
		slot := &b.Slots[at]
		slot.Progs = append(slot.Progs, &kernel.Cgroup2BPFProgram{Prog: p, Flags: flags})
		slot.Flags = uint8(flags)
		slot.Revision++
		return nil
	})
	if err != nil {
		panic(err)
	}
	p.IncRef()
	tr.reg.AttachChange(at, 1)
}

func eff(c *cgroup, at ebpf.CgroupAttachType) []*ebpf.Program {
	l := c.AcquireEffectiveBPF(at)
	if l == nil {
		return nil
	}
	defer l.Release()
	return append([]*ebpf.Program(nil), l.Progs()...)
}

func same(got []*ebpf.Program, want ...*ebpf.Program) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func TestBPFEffectiveInheritance(t *testing.T) {
	tr := newBPFTree()
	root := tr.root()
	parent := tr.child(root)
	early := tr.child(parent)
	p1, p2 := new(ebpf.Program), new(ebpf.Program)
	const at = ebpf.CGROUP_INET_EGRESS

	if len(eff(early, at)) != 0 {
		t.Fatal("effective programs before any attach")
	}
	tr.attach(parent, at, p1, linux.BPF_F_ALLOW_MULTI)
	// The child that existed gets it by recompute, one created later by
	// inheritance, a grandchild of the later one likewise.
	late := tr.child(parent)
	grand := tr.child(late)
	for name, c := range map[string]*cgroup{"parent": parent, "early": early, "late": late, "grand": grand} {
		if !same(eff(c, at), p1) {
			t.Errorf("%s: effective %v, want [p1]", name, eff(c, at))
		}
	}
	if len(eff(root, at)) != 0 || len(eff(parent, ebpf.CGROUP_INET_INGRESS)) != 0 {
		t.Errorf("root or another attach type got the program")
	}

	// The child's own multi program runs first, then the inherited one.
	tr.attach(early, at, p2, linux.BPF_F_ALLOW_MULTI)
	if !same(eff(early, at), p2, p1) || !same(eff(late, at), p1) {
		t.Errorf("early %v late %v", eff(early, at), eff(late, at))
	}
	// Detach recomputes the subtree.
	err := parent.WriteBPF(func(b *kernel.Cgroup2BPF, _ []*kernel.Cgroup2BPF) error {
		_, err := b.Detach(at, p1, true)
		return err
	})
	if err != nil {
		t.Fatalf("detach: %v", err)
	}
	if len(eff(parent, at)) != 0 || len(eff(late, at)) != 0 || len(eff(grand, at)) != 0 || !same(eff(early, at), p2) {
		t.Errorf("after detach: parent %v late %v grand %v early %v", eff(parent, at), eff(late, at), eff(grand, at), eff(early, at))
	}
}

func TestBPFEffectiveFlagModes(t *testing.T) {
	const at = ebpf.CGROUP_INET_INGRESS
	for _, tc := range []struct {
		name         string
		parentFlags  uint32
		childFlags   uint32
		wantInherits bool // the child's effective array still holds the parent's program
	}{
		{"override parent, own program overrides it", linux.BPF_F_ALLOW_OVERRIDE, linux.BPF_F_ALLOW_OVERRIDE, false},
		{"multi parent, own multi program adds", linux.BPF_F_ALLOW_MULTI, linux.BPF_F_ALLOW_MULTI, true},
		{"multi parent, own override program", linux.BPF_F_ALLOW_MULTI, linux.BPF_F_ALLOW_OVERRIDE, true},
	} {
		tr := newBPFTree()
		parent := tr.child(tr.root())
		child := tr.child(parent)
		pp, cp := new(ebpf.Program), new(ebpf.Program)
		tr.attach(parent, at, pp, tc.parentFlags)
		tr.attach(child, at, cp, tc.childFlags)
		want := []*ebpf.Program{cp}
		if tc.wantInherits {
			want = append(want, pp)
		}
		if !same(eff(child, at), want...) {
			t.Errorf("%s: effective %v, want %v", tc.name, eff(child, at), want)
		}
	}

	// A flag 0 parent program is inherited by a child without programs of its
	// own, and a new child sees it too.
	tr := newBPFTree()
	parent := tr.child(tr.root())
	pp := new(ebpf.Program)
	tr.attach(parent, at, pp, 0)
	if !same(eff(tr.child(parent), at), pp) {
		t.Errorf("flag 0 parent program not inherited")
	}
}

func TestBPFRelease(t *testing.T) {
	tr := newBPFTree()
	parent := tr.child(tr.root())
	c := tr.child(parent)
	p1, p2 := new(ebpf.Program), new(ebpf.Program)
	tr.attach(c, ebpf.CGROUP_INET_INGRESS, p1, linux.BPF_F_ALLOW_MULTI)
	tr.attach(c, ebpf.CGROUP_INET_INGRESS, p2, linux.BPF_F_ALLOW_MULTI)
	tr.attach(c, ebpf.CGROUP_INET_SOCK_CREATE, p1, 0)
	if !tr.reg.Attached(ebpf.CGROUP_INET_INGRESS) || !tr.reg.Attached(ebpf.CGROUP_INET_SOCK_CREATE) {
		t.Fatal("counters not raised by attach")
	}

	tr.fs.treeMu.Lock()
	c.releaseBPF()
	tr.fs.treeMu.Unlock()
	if tr.reg.Attached(ebpf.CGROUP_INET_INGRESS) || tr.reg.Attached(ebpf.CGROUP_INET_SOCK_CREATE) {
		t.Errorf("counters still raised after release")
	}
	if len(eff(c, ebpf.CGROUP_INET_INGRESS)) != 0 {
		t.Errorf("released cgroup still has effective programs")
	}
	c.IfBPF(func(b *kernel.Cgroup2BPF) {
		for at := range b.Slots {
			if len(b.Slots[at].Progs) != 0 {
				t.Errorf("slot %d still holds programs", at)
			}
		}
	})
}

// TestBPFDetachRules covers __cgroup_bpf_detach's entry lookup.
func TestBPFDetachRules(t *testing.T) {
	const at = ebpf.CGROUP_INET_EGRESS
	tr := newBPFTree()
	c := tr.child(tr.root())
	p1, p2 := new(ebpf.Program), new(ebpf.Program)
	detach := func(p *ebpf.Program, netCapable bool) error {
		return c.WriteBPF(func(b *kernel.Cgroup2BPF, _ []*kernel.Cgroup2BPF) error {
			_, err := b.Detach(at, p, netCapable)
			return err
		})
	}
	if err := detach(nil, true); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Errorf("detach from an empty slot: %v, want ENOENT", err)
	}
	tr.attach(c, at, p1, 0)
	if err := detach(p2, false); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Errorf("detach without the fd and without CAP_NET_ADMIN: %v, want EPERM", err)
	}
	if err := detach(nil, true); err != nil || len(eff(c, at)) != 0 {
		t.Errorf("detach of the only program without an fd: %v, effective %v", err, eff(c, at))
	}
	tr.attach(c, at, p1, linux.BPF_F_ALLOW_MULTI)
	if err := detach(nil, true); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("multi detach without a program: %v, want EINVAL", err)
	}
	if err := detach(p2, true); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Errorf("multi detach of an unattached program: %v, want ENOENT", err)
	}
	if err := detach(p1, true); err != nil {
		t.Errorf("multi detach: %v", err)
	}
	c.IfBPF(func(b *kernel.Cgroup2BPF) {
		if b.Slots[at].Flags != 0 {
			t.Errorf("slot flags %d after the last detach, want 0", b.Slots[at].Flags)
		}
	})
}

// TestBPFAttachDetachVsReaders attaches and detaches programs on a parent
// while readers (the hooks) fetch the effective arrays of its subtree (-race):
// a reader sees a whole array, never a torn one.
func TestBPFAttachDetachVsReaders(t *testing.T) {
	tr := newBPFTree()
	root := tr.root()
	parent := tr.child(root)
	kid := tr.child(parent)
	const at = ebpf.CGROUP_INET_EGRESS
	progs := []*ebpf.Program{new(ebpf.Program), new(ebpf.Program), new(ebpf.Program)}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				for _, c := range []*cgroup{parent, kid} {
					got := eff(c, at)
					if len(got) > len(progs) {
						t.Errorf("effective array of %d programs", len(got))
					}
					for _, p := range got {
						if p == nil {
							t.Errorf("nil program in an effective array")
						}
					}
				}
			}
		}()
	}
	for i := 0; i < 300; i++ {
		tr.attach(parent, at, progs[i%len(progs)], linux.BPF_F_ALLOW_MULTI)
		if err := parent.WriteBPF(func(b *kernel.Cgroup2BPF, _ []*kernel.Cgroup2BPF) error {
			s := &b.Slots[at]
			s.Progs = s.Progs[:len(s.Progs)-1]
			s.Revision++
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
}
