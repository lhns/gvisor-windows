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

import (
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sync"
)

// Context is one binder device: its context manager and its processes.
//
// Ported from Linux drivers/android/binder/context.rs (mainline a79543c1); see
// also struct binder_context in binder.c (v7.0). The process list of Rust is
// not kept: only freezing and debugfs use it, and both are dropped (ADR 0077).
type Context struct {
	// name is the device name, for diagnostics.
	name string

	mu sync.Mutex
	// manager is the context manager's node (strong ref), nil if none.
	//
	// +checklocks:mu
	manager *nodeRef
	// managerUID is the euid of the first context manager; later managers must
	// match it, also after the first one died.
	//
	// +checklocks:mu
	managerUID auth.KUID
	// +checklocks:mu
	managerUIDSet bool
	// deregistered is set by Deregister. Opening a deregistered device still
	// works while files of the device are open, as in the kernel.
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

// setManagerNode is Context::set_manager_node. It takes ownership of ref only
// on success.
func (c *Context) setManagerNode(ref *nodeRef, euid auth.KUID) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.manager != nil {
		// BINDER_SET_CONTEXT_MGR already set.
		return linuxerr.EBUSY
	}
	// If the context manager has been set before, use the same euid.
	if c.managerUIDSet && c.managerUID != euid {
		return linuxerr.EPERM
	}
	c.manager = ref
	c.managerUID = euid
	c.managerUIDSet = true
	return nil
}

// unsetManagerNode is Context::unset_manager_node.
func (c *Context) unsetManagerNode() {
	c.mu.Lock()
	ref := c.manager
	c.manager = nil
	c.mu.Unlock()
	ref.release()
}

// getManagerNode is Context::get_manager_node: a new ref to the manager's
// node; a dead reply if there is none.
func (c *Context) getManagerNode(strong bool) (*nodeRef, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.manager == nil {
		// The C driver reports -EINVAL here.
		return nil, newDeadWith(linuxerr.EINVAL)
	}
	return c.manager.clone(strong)
}
