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

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/defecttest"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// failingLink is a link endpoint whose writes fail with err.
type failingLink struct {
	*channel.Endpoint
	err tcpip.Error
}

func (l *failingLink) WritePackets(stack.PacketBufferList) (int, tcpip.Error) { return 0, l.err }

// fwdFamily holds what differs between IPv4 and IPv6 in the forwarding tests.
type fwdFamily struct {
	name   string
	proto  tcpip.NetworkProtocolNumber
	src    netip.Addr // a host on the input NIC's subnet
	inNIC  netip.Prefix
	outNIC netip.Prefix
	// dst returns a destination in slot n and route the /16 prefix that holds
	// it. Each test case has its own slot.
	dst   func(n byte) netip.Addr
	route func(n byte) netip.Prefix
}

var fwdV4 = fwdFamily{
	name:   "ipv4",
	proto:  header.IPv4ProtocolNumber,
	src:    netip.MustParseAddr("10.0.1.2"),
	inNIC:  netip.MustParsePrefix("10.0.1.1/24"),
	outNIC: netip.MustParsePrefix("10.0.2.1/24"),
	dst:    func(n byte) netip.Addr { return netip.AddrFrom4([4]byte{10, n, 0, 5}) },
	route:  func(n byte) netip.Prefix { return netip.PrefixFrom(netip.AddrFrom4([4]byte{10, n, 0, 0}), 16) },
}

var fwdV6 = fwdFamily{
	name:   "ipv6",
	proto:  header.IPv6ProtocolNumber,
	src:    netip.MustParseAddr("fd00:1::2"),
	inNIC:  netip.MustParsePrefix("fd00:1::1/64"),
	outNIC: netip.MustParsePrefix("fd00:2::1/64"),
	dst:    func(n byte) netip.Addr { return netip.AddrFrom16([16]byte{0: 0xfd, 1: n, 15: 5}) },
	route:  func(n byte) netip.Prefix { return netip.PrefixFrom(netip.AddrFrom16([16]byte{0: 0xfd, 1: n}), 16) },
}

// newFwdStack builds a stack with a NIC 1 (input) and NIC 2 (output) on
// channel endpoints, forwarding on, and the on-link routes of both.
func newFwdStack(t *testing.T, f fwdFamily, out stack.LinkEndpoint) (s *stack.Stack, in *channel.Endpoint) {
	t.Helper()
	s = stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
	})
	in = channel.New(8, 1500, "")
	if err := s.CreateNIC(1, in); err != nil {
		t.Fatalf("CreateNIC(1): %v", err)
	}
	if err := s.CreateNIC(2, out); err != nil {
		t.Fatalf("CreateNIC(2): %v", err)
	}
	for id, p := range map[tcpip.NICID]netip.Prefix{1: f.inNIC, 2: f.outNIC} {
		if err := s.AddProtocolAddress(id, tcpip.ProtocolAddress{Protocol: f.proto, AddressWithPrefix: p}, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress(%d): %v", id, err)
		}
	}
	if err := s.SetForwardingDefaultAndAllNICs(f.proto, true); err != nil {
		t.Fatalf("SetForwardingDefaultAndAllNICs: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: f.inNIC.Masked(), NIC: 1},
		{Destination: f.outNIC.Masked(), NIC: 2},
	})
	return s, in
}

// udpPacket builds a UDP packet src -> dst with a 4 byte payload.
func udpPacket(f fwdFamily, dst netip.Addr) *stack.PacketBuffer {
	const payload = 4
	l4 := header.UDPMinimumSize + payload
	var b []byte
	if f.proto == header.IPv4ProtocolNumber {
		b = make([]byte, header.IPv4MinimumSize+l4)
		ip := header.IPv4(b)
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(b)),
			TTL:         64,
			Protocol:    uint8(header.UDPProtocolNumber),
			SrcAddr:     f.src,
			DstAddr:     dst,
		})
		ip.SetChecksum(^ip.CalculateChecksum())
		header.UDP(b[header.IPv4MinimumSize:]).Encode(&header.UDPFields{SrcPort: 1234, DstPort: 53, Length: uint16(l4)})
	} else {
		b = make([]byte, header.IPv6MinimumSize+l4)
		header.IPv6(b).Encode(&header.IPv6Fields{
			PayloadLength:     uint16(l4),
			TransportProtocol: header.UDPProtocolNumber,
			HopLimit:          64,
			SrcAddr:           f.src,
			DstAddr:           dst,
		})
		header.UDP(b[header.IPv6MinimumSize:]).Encode(&header.UDPFields{SrcPort: 1234, DstPort: 53, Length: uint16(l4)})
	}
	return stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
}

// icmpUnreachable drains ep and returns the type and code of the first ICMP
// destination unreachable of the family, if any.
func icmpUnreachable(t *testing.T, f fwdFamily, ep *channel.Endpoint) (code byte, ok bool) {
	t.Helper()
	for pkt := ep.Read(); pkt != nil; pkt = ep.Read() {
		v := pkt.ToView()
		b := v.AsSlice()
		if f.proto == header.IPv4ProtocolNumber && len(b) >= header.IPv4MinimumSize && header.IPv4(b).TransportProtocol() == header.ICMPv4ProtocolNumber {
			if i := header.ICMPv4(header.IPv4(b).Payload()); len(i) >= header.ICMPv4MinimumSize && i.Type() == header.ICMPv4DstUnreachable {
				code, ok = byte(i.Code()), true
			}
		}
		if f.proto == header.IPv6ProtocolNumber && len(b) >= header.IPv6MinimumSize && header.IPv6(b).TransportProtocol() == header.ICMPv6ProtocolNumber {
			if i := header.ICMPv6(header.IPv6(b).Payload()); len(i) >= header.ICMPv6MinimumSize && i.Type() == header.ICMPv6DstUnreachable {
				code, ok = byte(i.Code()), true
			}
		}
		v.Release()
		pkt.DecRef()
	}
	return code, ok
}

// forward injects a packet to dst on the input NIC and fails the test if the
// stack panics. It reports whether the test can go on (a stack that panicked
// may hold locks, so it must not be destroyed).
func forward(t *testing.T, f fwdFamily, in *channel.Endpoint, dst netip.Addr) bool {
	t.Helper()
	// Drains what the NICs sent while coming up (MLD reports, for one).
	in.Drain()
	pkt := udpPacket(f, dst)
	defer pkt.DecRef()
	return upstreamNoPanic(t, "forwarding", func() { in.InjectInbound(f.proto, pkt) })
}

// TestForwardRouteErrors (R2, ADR 0087): a forwarded packet whose route lookup
// fails with a policy routing error gets the ICMP error Linux sends and counts
// as unrouteable; the stack does not panic. Linux: ip_route_input_slow sets
// the error of the dst entry and ip_error / ip6_pkt_drop turn it into
// EHOSTUNREACH: host unreachable, ENETUNREACH: net unreachable, EACCES:
// administratively prohibited (v4 code 13, ICMPv6 code 1), EINVAL (blackhole):
// no reply.
func TestForwardRouteErrors(t *testing.T) {
	const (
		slotProhibit    = 9
		slotBlackhole   = 8
		slotUnreachable = 7
		slotRouteUnr    = 6
		slotRouteProh   = 5
		slotRouteBlack  = 4
	)
	for _, f := range []fwdFamily{fwdV4, fwdV6} {
		noRoute := byte(header.ICMPv4NetUnreachable)
		hostUnr := byte(header.ICMPv4HostUnreachable)
		prohibited := byte(header.ICMPv4AdminProhibited)
		if f.proto == header.IPv6ProtocolNumber {
			// ip6_pkt_discard (every unreachable error) sends ICMPV6_NOROUTE, ip6_pkt_prohibit
			// ICMPV6_ADM_PROHIBITED.
			noRoute, hostUnr, prohibited = byte(header.ICMPv6NetworkUnreachable), byte(header.ICMPv6NetworkUnreachable), byte(header.ICMPv6Prohibited)
		}
		for _, tc := range []struct {
			name     string
			slot     byte
			rule     stack.RuleAction // used if byRule
			byRule   bool
			routeTyp tcpip.RouteType
			wantCode byte
			wantICMP bool
		}{
			{"rule prohibit", slotProhibit, stack.RuleProhibit, true, 0, prohibited, true},
			{"rule blackhole", slotBlackhole, stack.RuleBlackhole, true, 0, 0, false},
			{"rule unreachable", slotUnreachable, stack.RuleUnreachable, true, 0, noRoute, true},
			{"route unreachable", slotRouteUnr, 0, false, tcpip.RouteUnreachable, hostUnr, true},
			{"route prohibit", slotRouteProh, 0, false, tcpip.RouteProhibit, prohibited, true},
			{"route blackhole", slotRouteBlack, 0, false, tcpip.RouteBlackhole, 0, false},
		} {
			t.Run(f.name+"/"+tc.name, func(t *testing.T) {
				in0 := channel.New(8, 1500, "")
				s, in := newFwdStack(t, f, in0)
				routes := []tcpip.Route{
					{Destination: f.inNIC.Masked(), NIC: 1},
					{Destination: f.outNIC.Masked(), NIC: 2},
				}
				if !tc.byRule {
					routes = append(routes, tcpip.Route{Destination: f.route(tc.slot), Type: tc.routeTyp})
				}
				s.SetRouteTable(routes)
				if tc.byRule {
					err := s.UpdateRouteRules(f.proto, func(rules []stack.RouteRule) ([]stack.RouteRule, tcpip.Error) {
						r := stack.RouteRule{Priority: 100, Action: tc.rule, Dst: f.route(tc.slot), UIDEnd: ^uint32(0), SuppressPrefixlen: -1}
						// Behind the local rule (priority 0), before main.
						return slices.Insert(rules, 1, r), nil
					})
					if err != nil {
						t.Fatalf("UpdateRouteRules: %v", err)
					}
				}
				before := s.Stats().IP.Forwarding.Unrouteable.Value()
				if !forward(t, f, in, f.dst(tc.slot)) {
					return
				}
				defer s.Destroy()
				code, ok := icmpUnreachable(t, f, in)
				if ok != tc.wantICMP || (ok && code != tc.wantCode) {
					t.Errorf("ICMP destination unreachable: got code %d (sent %t), want code %d (sent %t)", code, ok, tc.wantCode, tc.wantICMP)
				}
				if got := s.Stats().IP.Forwarding.Unrouteable.Value() - before; got != 1 {
					t.Errorf("Forwarding.Unrouteable grew by %d, want 1", got)
				}
			})
		}
	}
}

// TestForwardWriteErrors (R2): a forwarding write error that no Linux path
// maps. A permission error (an eBPF egress deny) is an ordinary drop. Any
// other error is a defect (dropped and counted), not a panic.
func TestForwardWriteErrors(t *testing.T) {
	for _, f := range []fwdFamily{fwdV4, fwdV6} {
		defect := &tcpip.Defects.IPv4ForwardingError
		if f.proto == header.IPv6ProtocolNumber {
			defect = &tcpip.Defects.IPv6ForwardingError
		}
		for _, tc := range []struct {
			name       string
			err        tcpip.Error
			wantDefect uint64
		}{
			{"not permitted", &tcpip.ErrNotPermitted{}, 0},
			{"unmapped error", &tcpip.ErrInvalidEndpointState{}, 1},
		} {
			t.Run(f.name+"/"+tc.name, func(t *testing.T) {
				out := &failingLink{Endpoint: channel.New(8, 1500, ""), err: tc.err}
				s, in := newFwdStack(t, f, out)
				before := s.Stats().IP.Forwarding.Errors.Value()
				ok := true
				grew := defecttest.Expect(t, defect, func() {
					ok = forward(t, f, in, f.outNIC.Addr().Next())
				})
				if !ok {
					return
				}
				if grew != tc.wantDefect {
					t.Errorf("defect hit %d times, want %d", grew, tc.wantDefect)
				}
				if _, sent := icmpUnreachable(t, f, in); sent {
					t.Errorf("an ICMP error was sent, want a silent drop")
				}
				if got := s.Stats().IP.Forwarding.Errors.Value() - before; got != 1 {
					t.Errorf("Forwarding.Errors grew by %d, want 1", got)
				}
				s.Destroy()
			})
		}
	}
}
