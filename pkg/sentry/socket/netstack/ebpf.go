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
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/ebpfhooks"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/bpffs"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/ebpffd"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/sockfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/socket/netfilter"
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
	ebpfhooks.SetSandboxRunner(runner)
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

// iptablesMapper is what SetEntries is given: the task's user namespace, and
// with --ebpf also the means to resolve the programs of bpf matches in the
// task's context (netfilter.BPFProgramResolver).
func iptablesMapper(t *kernel.Task) netfilter.IDMapper {
	ns := t.Credentials().UserNamespace
	if t.Kernel().EBPF() == nil {
		return ns
	}
	return ruleMapper{UserNamespace: ns, t: t}
}

type ruleMapper struct {
	*auth.UserNamespace
	t *kernel.Task
}

var _ netfilter.BPFProgramResolver = ruleMapper{}

// SocketFilterFromFD implements netfilter.BPFProgramResolver
// (__bpf_mt_check_fd: bpf_prog_get_type of a SOCKET_FILTER program).
func (m ruleMapper) SocketFilterFromFD(fd int32) (*ebpf.Program, error) {
	file := m.t.GetFile(fd)
	if file == nil {
		return nil, linuxerr.EBADF
	}
	defer file.DecRef(m.t)
	pfd, ok := file.Impl().(*ebpffd.ProgramFD)
	if !ok || pfd.Program().ProgType() != linux.BPF_PROG_TYPE_SOCKET_FILTER {
		return nil, linuxerr.EINVAL
	}
	prog := pfd.Program()
	prog.IncRef()
	return prog, nil
}

// SocketFilterFromPath implements netfilter.BPFProgramResolver
// (__bpf_mt_check_path: bpf_prog_get_type_path). The path is resolved like
// kern_path with LOOKUP_FOLLOW; what is not a pin is EACCES, a map EINVAL.
func (m ruleMapper) SocketFilterFromPath(path string) (*ebpf.Program, error) {
	t := m.t
	root := t.FSContext().RootDirectory()
	defer root.DecRef(t)
	fp := fspath.Parse(path)
	start := root
	if !fp.Absolute {
		start = t.FSContext().WorkingDirectory()
		defer start.DecRef(t)
	}
	vd, err := t.Kernel().VFS().GetDentryAt(t, t.Credentials(), &vfs.PathOperation{
		Root:               root,
		Start:              start,
		Path:               fp,
		FollowFinalSymlink: true,
	}, &vfs.GetDentryOptions{})
	if err != nil {
		return nil, err
	}
	defer vd.DecRef(t)
	pinned, err := bpffs.ObjectOf(t, t.Credentials(), vd, 0)
	if err != nil {
		return nil, err
	}
	if pinned.Map != nil {
		pinned.Map.DecRef(t)
		return nil, linuxerr.EINVAL
	}
	if pinned.Prog.ProgType() != linux.BPF_PROG_TYPE_SOCKET_FILTER {
		pinned.Prog.DecRef()
		return nil, linuxerr.EINVAL
	}
	return pinned.Prog, nil
}
