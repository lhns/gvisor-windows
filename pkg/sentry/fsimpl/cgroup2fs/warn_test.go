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
	"reflect"
	"testing"

	"gvisor.dev/gvisor/pkg/sentry/kernel"
)

func TestUnenforcedWarnings(t *testing.T) {
	fs := &filesystem{}
	parent := testCgroup(fs, nil, "/pod")
	c := testCgroup(fs, parent, "/pod/ctr")
	mem := &memory{c: c}
	io := newIOCtrl(c, nil)
	set := c.closestCtrls.Load()
	set[kernel.Cgroup2Memory] = mem
	set[kernel.Cgroup2IO] = io

	if got := c.UnenforcedWarnings(); got != nil {
		t.Fatalf("defaults warn: %q", got)
	}
	cpuOf(parent).weight.Store(500) // inherited settings are not the container's
	if got := c.UnenforcedWarnings(); got != nil {
		t.Fatalf("parent's weight warns: %q", got)
	}

	cpuOf(c).weight.Store(500)
	mem.lowBytes.Store(1 << 20)
	io.weight = 300
	io.max["8:0"] = "rbps=1000"
	want := []string{
		"gvisor-windows: --cpu-shares is not enforced\n",
		"gvisor-windows: --memory-reservation is not enforced\n",
		"gvisor-windows: --blkio-weight is not enforced\n",
		"gvisor-windows: block I/O device limits are not enforced\n",
	}
	got := c.UnenforcedWarnings()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("warnings = %q, want %q", got, want)
	}
	if again := c.UnenforcedWarnings(); again != nil {
		t.Errorf("second call warns again: %q", again)
	}
}
