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
	"gvisor.dev/gvisor/pkg/sentry/ebpfhooks"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/sockfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/tcpip"
)

// Per-socket BPF state (ADR 0079 "Hooks"), present only with --ebpf: see
// pkg/sentry/ebpfhooks.SockState.

// newSockBPF returns the BPF state of a socket t creates: uid is the task's
// fsuid (sk_uid), the cgroup its cgroup2 at creation (sk_cgrp_data).
func newSockBPF(t *kernel.Task, family int, skType linux.SockType, protocol int) *ebpfhooks.SockState {
	var cg ebpfhooks.Cgroup
	if c, ok := t.Cgroup2().(ebpfhooks.Cgroup); ok {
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
