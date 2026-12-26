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

// EBPF returns the sandbox's eBPF state, or nil if --ebpf is off.
func (k *Kernel) EBPF() *ebpf.Registry {
	return k.ebpf
}
