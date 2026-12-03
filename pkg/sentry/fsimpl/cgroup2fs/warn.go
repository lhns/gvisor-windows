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
	"gvisor.dev/gvisor/pkg/sentry/kernel"
)

// Settings that are stored but not enforced (ADR 0038). The engine accepts the
// flags that write them and has no other way to tell the user, so the kernel
// asks UnenforcedWarnings at the first exec of a container and prints the
// lines to the container's stderr.

// cpuWeightEnforced says whether cpu.weight (--cpu-shares) has an effect: it
// does, as a Windows job weight (measured, ADR 0038). Return false to make
// cpu.weight warn again.
func cpuWeightEnforced() bool { return true }

// UnenforcedWarnings implements kernel.Cgroup2.UnenforcedWarnings. It looks at
// the settings of the cgroup itself, not at the ones it inherits.
func (c *cgroup) UnenforcedWarnings() []string {
	set := c.closestCtrls.Load()
	if set == nil {
		return nil
	}
	var lines []string
	if cc, ok := set[kernel.Cgroup2CPU].(*cpu); ok && cc.c == c && !cpuWeightEnforced() && cc.weight.Load() != 100 {
		lines = append(lines, "--cpu-shares is not enforced")
	}
	if m, ok := set[kernel.Cgroup2Memory].(*memory); ok && m.c == c && m.lowBytes.Load() != 0 {
		lines = append(lines, "--memory-reservation is not enforced")
	}
	if i, ok := set[kernel.Cgroup2IO].(*ioCtrl); ok && i.c == c {
		i.mu.Lock()
		weight, devWeights, max := i.weight != ioWeightDefault, len(i.devWeights) > 0, len(i.max) > 0
		i.mu.Unlock()
		if weight {
			lines = append(lines, "--blkio-weight is not enforced")
		}
		if devWeights {
			lines = append(lines, "--blkio-weight-device is not enforced")
		}
		if max {
			lines = append(lines, "block I/O device limits are not enforced")
		}
	}
	if len(lines) == 0 || c.warned.Swap(true) {
		return nil
	}
	for i, l := range lines {
		lines[i] = "gvisor-windows: " + l + "\n"
	}
	return lines
}
