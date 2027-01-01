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
	"net/netip"
	"slices"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/defecttest"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// natPreroutingStack is a stack with one NIC (10.0.0.1/24 if withAddr) whose
// nat PREROUTING chain starts with target.
func natPreroutingStack(t *testing.T, withAddr bool, target stack.Target) (*stack.Stack, *channel.Endpoint) {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	ep := channel.New(1, 1500, "")
	ep.LinkEPCapabilities = stack.CapabilityRXChecksumOffload
	if err := s.CreateNIC(1, ep); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	if withAddr {
		addr := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: netip.PrefixFrom(rejectLocalAddr, 24)}
		if err := s.AddProtocolAddress(1, addr, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress: %v", err)
		}
	}
	s.SetRouteTable([]tcpip.Route{{Destination: netip.PrefixFrom(rejectLocalAddr, 24).Masked(), NIC: 1}})

	ipt := s.IPTables()
	tbl := ipt.GetTable(stack.NATID, false /* ipv6 */)
	tbl.Rules = slices.Clone(tbl.Rules)
	tbl.Rules[tbl.BuiltinChains[stack.Prerouting]].Target = target
	ipt.ForceReplaceTable(stack.NATID, tbl, false /* ipv6 */)
	return s, ep
}

// injectSYN delivers a TCP SYN to the NIC and reports whether the stack went
// on without a panic.
func injectSYN(t *testing.T, ep *channel.Endpoint) bool {
	t.Helper()
	pkt := makeTCP4(header.IPv4MinimumSize+header.TCPMinimumSize, header.TCPMinimumSize, true /* zeroChecksum */)
	defer pkt.DecRef()
	pkt.RXChecksumValidated = true
	return upstreamNoPanic(t, "SYN through nat PREROUTING", func() { ep.InjectInbound(header.IPv4ProtocolNumber, pkt) })
}

// TestRedirectWithoutAddress (R3, ADR 0087): REDIRECT in PREROUTING on an
// interface that has no IPv4 address drops the packet, as Linux's
// nf_nat_redirect_ipv4 does (NF_DROP). It is not a defect.
func TestRedirectWithoutAddress(t *testing.T) {
	s, ep := natPreroutingStack(t, false /* withAddr */, &stack.RedirectTarget{
		NetworkProtocol: header.IPv4ProtocolNumber,
		Port:            8080,
	})
	if !injectSYN(t, ep) {
		return
	}
	defer s.Destroy()
	if got := s.Stats().IP.IPTablesPreroutingDropped.Value(); got != 1 {
		t.Errorf("IPTablesPreroutingDropped = %d, want 1 (a drop)", got)
	}
	if pkt := ep.Read(); pkt != nil {
		pkt.DecRef()
		t.Errorf("the stack answered a dropped SYN")
	}
}

// TestNATAddressFamily (R3): a NAT target holding an address of the other
// family than the packet's cannot bind NAT. The packet is dropped and a defect
// is counted (Linux rejects the rule at install time, so the state is
// unreachable there).
func TestNATAddressFamily(t *testing.T) {
	v6 := netip.MustParseAddr("fd00::77")
	for _, tc := range []struct {
		name   string
		target stack.Target
	}{
		{"dnat address", &stack.DNATTarget{Addr: v6, NetworkProtocol: header.IPv4ProtocolNumber, ChangeAddress: true}},
		{"dnat address and port", &stack.DNATTarget{Addr: v6, Port: 80, NetworkProtocol: header.IPv4ProtocolNumber, ChangeAddress: true, ChangePort: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, ep := natPreroutingStack(t, true /* withAddr */, tc.target)
			var ok bool
			grew := defecttest.Expect(t, &tcpip.Defects.NATAddressFamily, func() { ok = injectSYN(t, ep) })
			if !ok {
				return
			}
			defer s.Destroy()
			if grew != 1 {
				t.Errorf("nat_address_family defect hit %d times, want 1", grew)
			}
			if got := s.Stats().IP.IPTablesPreroutingDropped.Value(); got != 1 {
				t.Errorf("IPTablesPreroutingDropped = %d, want 1 (a drop)", got)
			}
		})
	}
}
