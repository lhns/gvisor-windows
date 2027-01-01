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

package defects_test

import (
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/defecttest"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Tests for the I-distant sites of ADR 0087: states that a validator at
// install time rules out, so only a composition bug reaches them. Each test
// installs the bad state directly, bypassing the validator.

// expectOneHit runs f, which must not panic, and checks d grew by exactly one.
func expectOneHit(t *testing.T, d *tcpip.Defect, what string, f func()) {
	t.Helper()
	var ok bool
	grew := defecttest.Expect(t, d, func() { ok = upstreamNoPanic(t, what, f) })
	if ok && grew != 1 {
		t.Errorf("%s: defect %s hit %d times, want 1", what, d.Name(), grew)
	}
}

// TestRejectWithUnknown: a REJECT type the protocol does not know sends
// nothing and returns an error instead of panicking.
func TestRejectWithUnknown(t *testing.T) {
	t.Run("ipv4", func(t *testing.T) {
		s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}})
		defer s.Destroy()
		h := s.NetworkProtocolInstance(ipv4.ProtocolNumber).(stack.RejectIPv4WithHandler)
		pkt := makeL4Packet(false, header.TCPProtocolNumber, false, tcpip.Address{}, tcpip.Address{})
		defer pkt.DecRef()
		expectOneHit(t, &tcpip.Defects.RejectWith, "ipv4 SendRejectionError", func() {
			if err := h.SendRejectionError(pkt, stack.RejectIPv4WithICMPType(99), stack.Input); err == nil {
				t.Error("SendRejectionError(unknown type) = nil, want an error")
			}
		})
	})
	t.Run("ipv6", func(t *testing.T) {
		s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv6.NewProtocol}})
		defer s.Destroy()
		h := s.NetworkProtocolInstance(ipv6.ProtocolNumber).(stack.RejectIPv6WithHandler)
		pkt := makeL4Packet(true, header.TCPProtocolNumber, false, tcpip.Address{}, tcpip.Address{})
		defer pkt.DecRef()
		expectOneHit(t, &tcpip.Defects.RejectWith, "ipv6 SendRejectionError", func() {
			if err := h.SendRejectionError(pkt, stack.RejectIPv6WithICMPType(99), stack.Input); err == nil {
				t.Error("SendRejectionError(unknown type) = nil, want an error")
			}
		})
	})
}

// TestNATHook: NAT reached at the forward hook or at an unknown hook marks the
// packet for the drop (the callers drop on the mark) instead of panicking.
func TestNATHook(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(pkt *stack.PacketBuffer)
	}{
		{"iptables/forward", func(pkt *stack.PacketBuffer) { stack.IPTHandlePacket(pkt, stack.Forward, nil) }},
		{"iptables/unknown", func(pkt *stack.PacketBuffer) { stack.IPTHandlePacket(pkt, stack.Hook(99), nil) }},
		{"nftables/forward", func(pkt *stack.PacketBuffer) { stack.NFTApplyNAT(pkt, stack.NFForward, nil) }},
		{"nftables/unknown", func(pkt *stack.PacketBuffer) { stack.NFTApplyNAT(pkt, stack.NFHook(99), nil) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkt := makeL4Packet(false, header.TCPProtocolNumber, false, tcpip.Address{}, tcpip.Address{})
			defer pkt.DecRef()
			expectOneHit(t, &tcpip.Defects.IPTNATHook, tc.name, func() { tc.run(pkt) })
			if !pkt.NATRebound() {
				t.Error("the packet is not marked for the drop")
			}
		})
	}
}

// TestTargetProtocolMismatch: a NAT target run on a packet of the other
// network protocol drops it instead of panicking.
func TestTargetProtocolMismatch(t *testing.T) {
	const v6 = header.IPv6ProtocolNumber
	for _, tc := range []struct {
		name   string
		hook   stack.Hook
		target stack.Target
	}{
		{"dnat", stack.Prerouting, &stack.DNATTarget{NetworkProtocol: v6}},
		{"redirect", stack.Output, &stack.RedirectTarget{NetworkProtocol: v6}},
		{"snat", stack.Postrouting, &stack.SNATTarget{NetworkProtocol: v6}},
		{"masquerade", stack.Postrouting, &stack.MasqueradeTarget{NetworkProtocol: v6}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkt := makeL4Packet(false, header.TCPProtocolNumber, false, tcpip.Address{}, tcpip.Address{})
			defer pkt.DecRef()
			expectOneHit(t, &tcpip.Defects.IPTTargetProtocol, tc.name, func() {
				if v, _ := tc.target.Action(pkt, tc.hook, nil, nil); v != stack.RuleDrop {
					t.Errorf("Action = %d, want RuleDrop", v)
				}
			})
		})
	}
}

// TestFilterAddress: an IPHeaderFilter whose address is neither IPv4 nor IPv6
// reports protocol 0, which no packet matches.
func TestFilterAddress(t *testing.T) {
	expectOneHit(t, &tcpip.Defects.IPTFilterAddr, "NetworkProtocol", func() {
		if got := (stack.IPHeaderFilter{}).NetworkProtocol(); got != 0 {
			t.Errorf("NetworkProtocol() = %d, want 0", got)
		}
	})
}

// verdictTarget returns a fixed verdict.
type verdictTarget struct{ v stack.RuleVerdict }

func (t *verdictTarget) Action(*stack.PacketBuffer, stack.Hook, *stack.Route, stack.AddressableEndpoint) (stack.RuleVerdict, int) {
	return t.v, 0
}

// inputTable returns a filter table whose INPUT chain starts at rule 0 and
// underflows at the last rule.
func inputTable(rules ...stack.Rule) stack.Table {
	tbl := stack.Table{Rules: rules}
	for h := range tbl.BuiltinChains {
		tbl.BuiltinChains[h] = stack.HookUnset
		tbl.Underflows[h] = stack.HookUnset
	}
	tbl.BuiltinChains[stack.Input] = 0
	tbl.Underflows[stack.Input] = len(rules) - 1
	return tbl
}

// TestUnknownVerdict: a target or underflow that returns a verdict the
// traversal does not know drops the packet instead of panicking.
func TestUnknownVerdict(t *testing.T) {
	rule := func(v stack.RuleVerdict) stack.Rule {
		return stack.Rule{Filter: stack.EmptyFilter4(), Target: &verdictTarget{v}}
	}
	for _, tc := range []struct {
		name  string
		rules []stack.Rule
	}{
		{"rule/unknown", []stack.Rule{rule(99), rule(stack.RuleAccept)}},
		{"underflow/unknown", []stack.Rule{rule(stack.RuleReturn), rule(99)}},
		{"underflow/jump", []stack.Rule{rule(stack.RuleReturn), rule(stack.RuleJump)}},
		{"underflow/return", []stack.Rule{rule(stack.RuleReturn), rule(stack.RuleReturn)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := stack.New(stack.Options{})
			defer s.Destroy()
			it := s.IPTables()
			it.ForceReplaceTable(stack.FilterID, inputTable(tc.rules...), false)
			pkt := makeL4Packet(false, header.TCPProtocolNumber, false, tcpip.Address{}, tcpip.Address{})
			defer pkt.DecRef()
			expectOneHit(t, &tcpip.Defects.IPTVerdict, tc.name, func() {
				if it.CheckInput(pkt, "eth0") {
					t.Error("CheckInput accepted the packet, want a drop")
				}
			})
		})
	}
}
