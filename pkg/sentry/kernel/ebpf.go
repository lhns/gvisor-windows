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

package kernel

import "gvisor.dev/gvisor/pkg/ebpf"

// EnableEBPF turns on eBPF objects for this sandbox (--ebpf, ADR 0079). Call
// once, before any task runs.
func (k *Kernel) EnableEBPF() {
	k.ebpf = ebpf.NewRegistry()
}

// ProgRegistry returns the registry that owns program IDs: EBPF with --ebpf,
// otherwise a store-only one (CGROUP_DEVICE programs are stored, never run;
// ADR 0079). Programs always have an ID and a counted lifetime so that
// BPF_PROG_GET_FD_BY_ID and BPF_PROG_QUERY work as on Linux. Programs
// restored from a checkpoint are not registered.
func (k *Kernel) ProgRegistry() *ebpf.Registry {
	if k.ebpf != nil {
		return k.ebpf
	}
	k.storeProgsOnce.Do(func() { k.storeProgs = ebpf.NewRegistry() })
	return k.storeProgs
}

// EBPF returns the sandbox's eBPF state, or nil if --ebpf is off.
func (k *Kernel) EBPF() *ebpf.Registry {
	return k.ebpf
}
