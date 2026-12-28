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
	"gvisor.dev/gvisor/pkg/ebpf"
)

// bpfRegistry returns the sandbox's eBPF state, or nil without --ebpf.
func (fs *filesystem) bpfRegistry() *ebpf.Registry {
	if fs.bpfReg != nil {
		return fs.bpfReg
	}
	if fs.k != nil {
		return fs.k.EBPF()
	}
	return nil
}

// AcquireEffectiveBPF implements kernel.Cgroup2.AcquireEffectiveBPF. Follows
// cgroup->bpf.effective in kernel/bpf/cgroup.c (Linux a79543c1), which is read
// under RCU; the reference stands in for the read-side critical section.
func (c *cgroup) AcquireEffectiveBPF(at ebpf.CgroupAttachType) *ebpf.ProgList {
	return c.bpfEff[at].Acquire()
}

// inheritBPF gives a new cgroup its parent's effective programs
// (cgroup_bpf_inherit): with nothing attached of its own, the effective set is
// exactly the parent's, shared. It does nothing without --ebpf.
//
// +checklocks:c.fs.treeMu
func (c *cgroup) inheritBPF() {
	if c.parent == nil || c.fs.bpfRegistry() == nil {
		return
	}
	for at := range c.bpfEff {
		c.bpfEff[at].Replace(c.parent.bpfEff[at].Acquire())
	}
}

// recomputeBPFLocked recomputes the cgroup's effective programs from what is
// attached to it and to its ancestors (compute_effective_progs for every
// attach type), and publishes them. The runs that hold the previous arrays
// keep them (and their programs) until they end.
//
// +checklocksread:c.fs.treeMu
func (c *cgroup) recomputeBPFLocked() {
	var chain []ebpf.CgroupLevel
	for at := range c.bpfEff {
		chain = chain[:0]
		for p := c; p != nil; p = p.parent {
			var l ebpf.CgroupLevel
			if b := p.bpf; b != nil { // +checklocksforce: c.fs.treeMu is locked
				s := &b.Slots[at]
				l.Flags = s.Flags
				for _, sp := range s.Progs {
					l.Progs = append(l.Progs, sp.Prog)
				}
			}
			chain = append(chain, l)
		}
		var list *ebpf.ProgList
		if progs := ebpf.EffectivePrograms(chain); len(progs) > 0 {
			list = ebpf.NewProgList(progs)
		}
		c.bpfEff[at].Replace(list)
	}
}

// releaseBPF drops what a removed cgroup holds (cgroup_bpf_release): its
// effective arrays, the reference on each attached program and its share of
// the sandbox's attach counts. A cgroup with children cannot be removed, so no
// other effective array depends on it. Runs in progress keep the arrays they
// hold.
//
// +checklocks:c.fs.treeMu
func (c *cgroup) releaseBPF() {
	reg := c.fs.bpfRegistry()
	for at := range c.bpfEff {
		c.bpfEff[at].Replace(nil)
	}
	if c.bpf == nil {
		return
	}
	for at := range c.bpf.Slots {
		slot := &c.bpf.Slots[at]
		for _, p := range slot.Progs {
			// Programs are counted with or without --ebpf; the attach
			// counts only with it.
			p.Prog.DecRef()
			if reg != nil {
				reg.AttachChange(ebpf.CgroupAttachType(at), -1)
			}
		}
		slot.Progs = nil
		slot.Flags = 0
	}
}
