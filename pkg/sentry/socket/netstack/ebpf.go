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

package netstack

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/sentry/ebpfhooks"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/sockfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Per-socket BPF state (ADR 0079 "Hooks"), present only with --ebpf: see
// pkg/sentry/ebpfhooks.SockState.

// newSockBPF returns the BPF state of a socket t creates: uid is the task's
// fsuid (sk_uid), the cgroup its cgroup2 at creation (sk_cgrp_data).
func newSockBPF(t *kernel.Task, family int, skType linux.SockType, protocol int) *ebpfhooks.SockState {
	var cg ebpfhooks.Cgroup
	if c := t.Cgroup2(); c != nil {
		cg = c
	}
	return ebpfhooks.NewSockState(t, uint32(t.Credentials().FilesystemKUID), cg, family, int(skType), protocol)
}

// attachSockBPF makes st the BPF state of the socket fd: SO_COOKIE reads it,
// and fchown(2) on the socket updates its uid (sockfs_setattr).
func attachSockBPF(fd *vfs.FileDescription, st *ebpfhooks.SockState) {
	fd.Impl().(*sock).bpf = st
	sockfs.SetChownHook(fd.Dentry(), st.SetUID)
}

// acceptedSockBPF returns the state of the socket accepted as ep: the
// endpoint's owner is a clone of the listener's (sk_clone), made when the
// handshake started.
func acceptedSockBPF(ep tcpip.Endpoint) *ebpfhooks.SockState {
	if o, ok := ep.(interface{ Owner() tcpip.PacketOwner }); ok {
		return ebpfhooks.OwnerState(o.Owner())
	}
	return nil
}

// kernelClock gives eBPF programs the application's CLOCK_MONOTONIC and
// CLOCK_BOOTTIME (bpf_ktime_get_ns, bpf_ktime_get_boot_ns).
type kernelClock struct{ k *kernel.Kernel }

func (c kernelClock) MonotonicNS() uint64 { return uint64(c.k.MonotonicClock().Now().Nanoseconds()) }
func (c kernelClock) BootNS() uint64      { return uint64(c.k.BoottimeClock().Now().Nanoseconds()) }

// bpfStacks tracks the netstack Stacks that get the cgroup-skb hooks: cgroup
// programs apply in every network namespace (the cgroup decides), so the root
// namespace's stack and every stack created for a guest namespace follow the
// same attach state. hooks is nil without --ebpf: then nothing is tracked.
var bpfStacks struct {
	sync.Mutex
	hooks  *ebpfhooks.Hooks
	active bool
	stacks map[*Stack]struct{}
}

func setBPFHooks(s *Stack, active bool) {
	if active {
		s.Stack.SetBPFHooks(bpfStacks.hooks)
	} else {
		s.Stack.SetBPFHooks(nil)
	}
}

// EnableBPFHooks makes the sandbox's eBPF registry install the cgroup-skb
// hooks on s, and on every stack registered later with RegisterBPFStack, while
// programs are attached (ADR 0079): until then netstack's hook sites cost one
// atomic load. Call it once with --ebpf, before the first task runs, for the
// root network namespace's stack. Programs run on the sandbox's virtual-CPU
// slots and the application clocks.
func EnableBPFHooks(k *kernel.Kernel, s *Stack) {
	reg := k.EBPF()
	if reg == nil {
		return
	}
	stack.SetBPFEnabled()
	runner := ebpfhooks.NewRunner(ebpf.NewCPUSlots(int(k.ApplicationCores())), kernelClock{k})
	bpfRT.Store(&bpfRuntime{runner: runner, reg: reg})
	bpfStacks.Lock()
	bpfStacks.hooks = ebpfhooks.NewHooks(runner)
	bpfStacks.stacks = map[*Stack]struct{}{s: {}}
	bpfStacks.Unlock()
	reg.OnSkbAttachChange = func(attached bool) {
		bpfStacks.Lock()
		defer bpfStacks.Unlock()
		bpfStacks.active = attached
		for st := range bpfStacks.stacks {
			setBPFHooks(st, attached)
		}
	}
}

// RegisterBPFStack gives the stack of a new (guest) network namespace the
// same eBPF hook state as the root one. It does nothing without --ebpf.
func RegisterBPFStack(s *Stack) {
	bpfStacks.Lock()
	defer bpfStacks.Unlock()
	if bpfStacks.hooks == nil {
		return
	}
	bpfStacks.stacks[s] = struct{}{}
	setBPFHooks(s, bpfStacks.active)
}

func unregisterBPFStack(s *Stack) {
	bpfStacks.Lock()
	delete(bpfStacks.stacks, s)
	bpfStacks.Unlock()
}
