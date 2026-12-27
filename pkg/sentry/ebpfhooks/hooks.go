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

package ebpfhooks

import (
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Hooks implements stack.BPFHooks: it resolves the packet's socket from its
// owner, takes the cgroup's effective programs and runs them over a __sk_buff
// built on the packet. A packet whose owner is not a SockState (raw, forwarded
// or ownerless packets) has no full socket and no program runs, as in
// BPF_CGROUP_RUN_PROG_INET_EGRESS/INGRESS (sk_fullsock check).
type Hooks struct {
	runner *Runner
}

var _ stack.BPFHooks = (*Hooks)(nil)

// NewHooks returns the netstack hooks running programs with r.
func NewHooks(r *Runner) *Hooks { return &Hooks{runner: r} }

// Runner returns the runner the hooks use.
func (h *Hooks) Runner() *Runner { return h.runner }

// CgroupSkbEgress implements stack.BPFHooks (BPF_CGROUP_INET_EGRESS,
// __cgroup_bpf_run_filter_skb). A denying program, a defect, or a retval error
// drops the packet; the congestion bit (NET_XMIT_CN) is dropped on the floor:
// netstack's TCP has no equivalent of tcp_enter_cwr on a local drop.
func (h *Hooks) CgroupSkbEgress(sock tcpip.PacketOwner, pkt *stack.PacketBuffer) bool {
	return h.runSkb(ebpf.CGROUP_INET_EGRESS, sock, pkt, false)
}

// CgroupSkbIngress implements stack.BPFHooks as sk_filter_trim_cap does: the
// cgroup program (BPF_CGROUP_INET_INGRESS, a deny is -EPERM) first, then the
// socket's own SO_ATTACH_BPF filter, which sees the packet from the transport
// header on and may trim it (never below the transport header). A false
// result drops the packet.
func (h *Hooks) CgroupSkbIngress(sock tcpip.PacketOwner, pkt *stack.PacketBuffer) bool {
	if !h.runSkb(ebpf.CGROUP_INET_INGRESS, sock, pkt, true) {
		return false
	}
	st := OwnerState(sock)
	if st == nil {
		return true
	}
	return st.filter.runIngress(h.runner, st, pkt)
}

func (h *Hooks) runSkb(at ebpf.CgroupAttachType, sock tcpip.PacketOwner, pkt *stack.PacketBuffer, ingress bool) bool {
	st := OwnerState(sock)
	if st == nil || st.cg == nil {
		return true
	}
	l := st.cg.AcquireEffectiveBPF(at)
	if l == nil {
		return true
	}
	cx := NewSkbCtx(pkt, st, ingress, h.runner.clock)
	v := h.runner.RunProgs(l.Progs(), collectsFlags(at), cx, Verdict{})
	cx.Release()
	l.Release()
	return !v.Denied
}

// AttachCallback returns the function to give Registry.OnSkbAttachChange for
// the stack s: hooks are installed while any cgroup-skb program is attached in
// the sandbox, and removed after the last detach, so that sandboxes without
// such programs pay one atomic load per hook site.
func (h *Hooks) AttachCallback(s *stack.Stack) func(attached bool) {
	return func(attached bool) {
		if attached {
			s.SetBPFHooks(h)
		} else {
			s.SetBPFHooks(nil)
		}
	}
}
