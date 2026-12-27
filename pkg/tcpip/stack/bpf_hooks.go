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

package stack

import (
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/tcpip"
)

// BPFHooks are the eBPF hook points netstack calls (ADR 0079 "Hooks"). netstack
// does not know eBPF: the Sentry implements this interface and installs it with
// SetBPFHooks only while at least one program of a relevant attach type is
// attached in the sandbox. Every hook site costs one atomic load (BPFHooks)
// when nothing is attached.
//
// Implementations run under netstack endpoint locks: they must not block,
// call back into netstack, or allocate per packet on the common path.
type BPFHooks interface {
	// CgroupSkbEgress runs BPF_CGROUP_INET_EGRESS for a locally generated
	// packet whose owner is sock (the owner set with Endpoint.SetOwner; nil
	// or a foreign owner means no full socket). It returns false to drop;
	// the caller then fails the send as Linux's ip_finish_output does.
	CgroupSkbEgress(sock tcpip.PacketOwner, pkt *PacketBuffer) bool

	// CgroupSkbIngress runs BPF_CGROUP_INET_INGRESS and the socket's
	// SO_ATTACH_BPF filter (sk_filter_trim_cap) at delivery to the socket
	// owned by sock, before transport state processing. It returns false to
	// drop; it may trim the packet to the filter's result.
	CgroupSkbIngress(sock tcpip.PacketOwner, pkt *PacketBuffer) bool
}

// bpfHooksBox holds a BPFHooks for atomic.Pointer.
type bpfHooksBox struct {
	h BPFHooks
}

// SetBPFHooks installs h, or removes the hooks if h is nil.
func (s *Stack) SetBPFHooks(h BPFHooks) {
	if h == nil {
		s.bpfHooks.Store(nil)
		return
	}
	s.bpfHooks.Store(&bpfHooksBox{h: h})
}

// BPFHooks returns the installed hooks, or nil. This is the one atomic load a
// hook site pays when nothing is attached.
func (s *Stack) BPFHooks() BPFHooks {
	if b := s.bpfHooks.Load(); b != nil {
		return b.h
	}
	return nil
}

// bpfEnabled is set once by the Sentry when it runs with --ebpf. Code that
// would otherwise pay per packet or per connection for eBPF bookkeeping (the
// per-socket owner clone of an accepted TCP socket) checks it first: one
// atomic load, false in every default container. It is process-wide: a Sentry
// is one sandbox.
var bpfEnabled atomicbitops.Bool

// SetBPFEnabled records that the sandbox runs with --ebpf.
func SetBPFEnabled() { bpfEnabled.Store(true) }

// BPFEnabled reports whether the sandbox runs with --ebpf.
func BPFEnabled() bool { return bpfEnabled.Load() }
