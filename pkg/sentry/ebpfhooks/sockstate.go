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

// Package ebpfhooks connects eBPF programs to the Sentry's sockets and to
// netstack (ADR 0079 "Hooks"): the per-socket BPF state, the runner that
// executes the effective programs of a cgroup with Linux's verdict rules, the
// program contexts (__sk_buff, bpf_sock, bpf_sock_addr, bpf_sockopt) and the
// stack.BPFHooks implementation.
//
// It follows kernel/bpf/cgroup.c (bpf_prog_run_array_cg,
// __cgroup_bpf_run_filter_*), net/core/filter.c (*_convert_ctx_access,
// bpf_get_socket_cookie, bpf_get_socket_uid), net/core/sock_diag.c
// (__sock_gen_cookie) and net/socket.c (sockfs_setattr) at Linux a79543c1.
//
// None of this is checkpointed: with --ebpf the sockets' owner is a SockState,
// which is not savable (eBPF objects are out of checkpoint scope, ADR 0079).
package ebpfhooks

import (
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/tcpip"
)

// Cgroup is what the hooks need of a cgroup v2 node: its effective program
// list for an attach type (kernel.Cgroup2.AcquireEffectiveBPF), nil if none,
// which the caller releases when its run is over.
type Cgroup interface {
	AcquireEffectiveBPF(at ebpf.CgroupAttachType) *ebpf.ProgList
}

// cookieGen is the sandbox-wide cookie counter (net->net_cookie / gen_cookie
// in __sock_gen_cookie). Cookies start at 1: 0 means "not generated yet".
var cookieGen atomic.Uint64

// SockState is the BPF state of one socket, and the tcpip.PacketOwner netstack
// keeps for it (Endpoint.SetOwner), so that every packet the socket sends
// leads back to it (PacketBuffer.Owner).
//
// KUID and KGID answer as the task that created the socket does, exactly as
// without --ebpf (iptables owner match). The BPF uid is separate: it is the
// socket's sk_uid, the creator's fsuid at creation, which fchown(2) on the
// socket changes (sockfs_setattr) and which get_socket_uid returns.
type SockState struct {
	creator tcpip.PacketOwner

	// Immutable.
	family   uint16
	skType   uint16
	protocol uint16

	// cg is the creator's cgroup2, kept alive by this reference (a Go pointer:
	// the socket keeps its cgroup's programs, as sk_cgrp_data does, until the
	// socket is freed). Nil if cgroup v2 was not in use.
	cg Cgroup

	uid    atomic.Uint32
	cookie atomic.Uint64

	// filter is the SO_ATTACH_BPF program (sk_filter), released when the socket
	// is closed.
	filter SocketFilter

	// unaccepted is set on the state of a TCP connection cloned from a
	// listener until accept(2) hands it to a socket: the endpoint's cleanup
	// then releases the inherited filter, which no socket close would for a
	// connection nobody accepts.
	unaccepted atomic.Bool
}

// Filter returns the socket's SO_ATTACH_BPF filter.
func (s *SockState) Filter() *SocketFilter { return &s.filter }

// NewSockState returns the state of a socket created by creator (which answers
// KUID and KGID) with the given fsuid, in cg (may be nil).
func NewSockState(creator tcpip.PacketOwner, fsuid uint32, cg Cgroup, family, skType, protocol int) *SockState {
	s := &SockState{
		creator:  creator,
		family:   uint16(family),
		skType:   uint16(skType),
		protocol: uint16(protocol),
		cg:       cg,
	}
	s.uid.Store(fsuid)
	return s
}

// KUID implements tcpip.PacketOwner.KUID.
func (s *SockState) KUID() uint32 { return s.creator.KUID() }

// KGID implements tcpip.PacketOwner.KGID.
func (s *SockState) KGID() uint32 { return s.creator.KGID() }

// UID returns sk_uid.
func (s *SockState) UID() uint32 { return s.uid.Load() }

// SetUID is sockfs_setattr's update of sk_uid on fchown(2).
func (s *SockState) SetUID(uid uint32) { s.uid.Store(uid) }

// Cookie is sock_gen_cookie: a non-zero unique id, generated on first use and
// stable afterwards.
func (s *SockState) Cookie() uint64 {
	if c := s.cookie.Load(); c != 0 {
		return c
	}
	n := cookieGen.Add(1)
	if s.cookie.CompareAndSwap(0, n) {
		return n
	}
	return s.cookie.Load()
}

// Cgroup returns the socket's cgroup, or nil.
func (s *SockState) Cgroup() Cgroup { return s.cg }

// Clone is the state of a socket accepted from s (sk_clone_lock): the same uid
// and cgroup, the listener's socket filter (with a reference of its own, as
// sk_filter_charge takes) and its own, not yet generated, cookie. The creator
// is shared, as the accepted endpoint shares the listener's owner without
// --ebpf. The uid is the listener's only until accept: sock_graft then sets it
// from the new socket's inode (the accepting task's fsuid), which the Sentry
// does with Accepted. Until then Release (called when the endpoint is cleaned
// up) drops the filter, so a connection nobody accepts leaks nothing.
func (s *SockState) Clone() tcpip.PacketOwner {
	n := &SockState{
		creator:  s.creator,
		family:   s.family,
		skType:   s.skType,
		protocol: s.protocol,
		cg:       s.cg,
	}
	n.uid.Store(s.uid.Load())
	n.unaccepted.Store(true)
	n.filter.inheritFrom(&s.filter)
	return n
}

// Accepted marks the state as belonging to an accepted socket, which releases
// the filter when it is closed.
func (s *SockState) Accepted() { s.unaccepted.Store(false) }

// Release drops what a connection that was cloned from a listener but never
// accepted holds: its inherited socket filter. The TCP endpoint calls it when
// it is cleaned up; it does nothing for an accepted socket (whose close
// releases the filter) or any other socket.
func (s *SockState) Release() {
	if s.unaccepted.Load() {
		s.filter.Release()
	}
}

// OwnerState returns the SockState behind a packet owner, or nil if o has
// none (no owner, or a task: raw and forwarded packets have no full socket).
func OwnerState(o tcpip.PacketOwner) *SockState {
	s, _ := o.(*SockState)
	return s
}
