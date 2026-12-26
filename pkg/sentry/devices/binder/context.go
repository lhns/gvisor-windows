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

// Package binder implements the Android binder driver in the Sentry (ADR
// 0077). binderfs (pkg/sentry/fsimpl/binderfs) creates one Context per device
// file; opening the file creates a Process.
//
// Binder state is not checkpointable: nothing here is saved.
package binder

import "gvisor.dev/gvisor/pkg/sync"

// Context is one binder device: its context manager and its processes.
//
// Ported from Linux drivers/android/binder/context.rs (mainline a79543c1); see
// also struct binder_context in binder.c (v7.0).
type Context struct {
	// name is the device name, for diagnostics.
	name string

	mu sync.Mutex
	// deregistered is set by Deregister. Opening a deregistered device still
	// works while files of the device are open, as in the kernel; M2 uses it
	// to stop handing out the context manager.
	//
	// +checklocks:mu
	deregistered bool
}

// NewContext returns a new, empty device.
func NewContext(name string) *Context {
	return &Context{name: name}
}

// Deregister is called when the device's file is removed or its binderfs is
// destroyed.
func (c *Context) Deregister() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deregistered = true
}
