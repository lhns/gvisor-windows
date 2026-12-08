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

import (
	"strings"
	"time"

	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

// warnUnenforcedTimeout bounds how long an exec waits for the warning to be
// written to a stderr that does not take it.
const warnUnenforcedTimeout = 100 * time.Millisecond

// warnUnenforced writes the cgroup's warnings about unenforced settings (ADR
// 0038) to the task's stderr, once per cgroup: the first exec of a task in a
// container's cgroup is its entrypoint, after the runtime wrote the limits and
// moved the process in. Errors are ignored and a stderr that blocks does not
// hold up the exec.
func (t *Task) warnUnenforced() {
	cg := t.Cgroup2()
	if cg == nil {
		return
	}
	lines := cg.UnenforcedWarnings()
	if len(lines) == 0 {
		return
	}
	fd := t.GetFile(2)
	if fd == nil {
		return
	}
	msg := []byte(strings.Join(lines, ""))
	done := make(chan struct{})
	// The goroutine outlives the task's own context (which only its goroutine may use), so it uses the kernel's.
	ctx := t.Kernel().SupervisorContext()
	go func() {
		defer close(done)
		defer fd.DecRef(ctx)
		if fd.IsWritable() {
			fd.Write(ctx, usermem.BytesIOSequence(msg), vfs.WriteOptions{})
		}
	}()
	select {
	case <-done:
	case <-time.After(warnUnenforcedTimeout):
	}
}
