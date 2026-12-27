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

import "gvisor.dev/gvisor/pkg/abi/linux"

// CgroupLevel is what one cgroup holds for one attach type: the slot flags
// (BPF_F_ALLOW_OVERRIDE, BPF_F_ALLOW_MULTI) and the attached programs in
// attach order.
type CgroupLevel struct {
	Flags uint8
	Progs []*Program
}

// EffectivePrograms returns the programs that run for a cgroup and attach
// type, in order. chain is the cgroup first, then its ancestors up to the
// root. It is compute_effective_progs (kernel/bpf/cgroup.c, Linux a79543c1)
// without BPF_F_PREORDER: the cgroup's own programs come first, and an
// ancestor's programs follow only if it allows multi or nothing nearer holds
// programs (a non-multi ancestor yields to programs of its descendants).
//
// The slice is new and never modified after, so it can be published with an
// atomic pointer.
func EffectivePrograms(chain []CgroupLevel) []*Program {
	var out []*Program
	for _, l := range chain {
		if len(out) == 0 || l.Flags&linux.BPF_F_ALLOW_MULTI != 0 {
			out = append(out, l.Progs...)
		}
	}
	return out
}
