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

package binder

import "gvisor.dev/gvisor/pkg/sentry/kernel"

// Process is the binder state of one open file: one per open of a device.
//
// Ported from Linux drivers/android/binder/process.rs (mainline a79543c1); see
// also struct binder_proc in binder.c (v7.0). M2 fills it.
type Process struct {
	// ctx is the device the file was opened on. Immutable.
	ctx *Context

	// tg is the thread group that opened the file (the kernel's proc->tsk
	// group leader). Immutable; nil if the open had no task.
	tg *kernel.ThreadGroup

	// mmap is the receive buffer (mmap.go).
	mmap mmapState
}

func newProcess(ctx *Context, tg *kernel.ThreadGroup) *Process {
	return &Process{ctx: ctx, tg: tg}
}

// release is called when the file is closed.
func (p *Process) release() { p.mmap.release() }
