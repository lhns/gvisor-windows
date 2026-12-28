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

import "testing"

func TestCheckEBPFSubcontainer(t *testing.T) {
	for _, tc := range []struct {
		name        string
		ebpf        bool
		cgroup      InSandboxCgroupType
		root, sub   bool
		wantRefusal bool
	}{
		{"ebpf off, shared cgroups", false, InSandboxCgroupV1, false, false, false},
		{"ebpf on, separate subtrees", true, InSandboxCgroupV2, true, true, false},
		{"ebpf on, cgroup v1", true, InSandboxCgroupV1, true, true, true},
		{"ebpf on, root container without its own cgroup", true, InSandboxCgroupV2, false, true, true},
		{"ebpf on, subcontainer without its own cgroup", true, InSandboxCgroupV2, true, false, true},
	} {
		c := &Config{EBPF: tc.ebpf, InSandboxCgroup: tc.cgroup}
		if err := c.CheckEBPFSubcontainer(tc.root, tc.sub); (err != nil) != tc.wantRefusal {
			t.Errorf("%s: err = %v, want refusal %v", tc.name, err, tc.wantRefusal)
		}
	}
}
