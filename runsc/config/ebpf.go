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

package config

import "fmt"

// CheckEBPFSubcontainer refuses a second container in an --ebpf sandbox unless
// every container runs in a cgroup2 subtree of its own (owner decision, ADR
// 0079): cgroup eBPF programs, their effective arrays and the attach counters
// are per sandbox state keyed by cgroup, and a container that shares a
// cgroup with another, or sits above it, would run or detach the other's
// programs. rootOwnCgroup and subOwnCgroup say whether the first container
// and the one being started get a per-container cgroup (in-sandbox cgroup v2
// and a cgroup mount in their spec).
func (c *Config) CheckEBPFSubcontainer(rootOwnCgroup, subOwnCgroup bool) error {
	if !c.EBPF {
		return nil
	}
	if c.InSandboxCgroup != InSandboxCgroupV2 {
		return fmt.Errorf("--ebpf with more than one container in the sandbox needs --in-sandbox-cgroup=v2: each container must run in its own cgroup2 subtree")
	}
	if !rootOwnCgroup || !subOwnCgroup {
		return fmt.Errorf("--ebpf with more than one container in the sandbox needs a cgroup mount in every container's spec: each container must run in its own cgroup2 subtree")
	}
	return nil
}
