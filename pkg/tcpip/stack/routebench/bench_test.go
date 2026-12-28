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

// Package routebench_test measures the route lookup hot path (ADR 0082). It
// uses only API that exists before policy routing, so the same file builds
// against the base tree and the head tree and the route-bench workflow can
// compare them on one runner.
package routebench_test

import (
	"bytes"
	"fmt"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const nicID = 1

func newStack(b *testing.B, ep *channel.Endpoint, addr netip.Prefix, proto tcpip.NetworkProtocolNumber, routes []tcpip.Route) *stack.Stack {
	b.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
	})
	b.Cleanup(s.Close)
	if err := s.CreateNICWithOptions(nicID, ep, stack.NICOptions{Name: "eth0"}); err != nil {
		b.Fatalf("CreateNIC: %v", err)
	}
	pa := tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: addr}
	if err := s.AddProtocolAddress(nicID, pa, stack.AddressProperties{}); err != nil {
		b.Fatalf("AddProtocolAddress: %v", err)
	}
	s.SetRouteTable(routes)
	return s
}

// v4Routes returns 10.0.0.0/24 on eth0, extra more specific routes that do not
// match the lookup target, and the default via 10.0.0.1.
func v4Routes(extra int) []tcpip.Route {
	routes := []tcpip.Route{{Destination: netip.MustParsePrefix("10.0.0.0/24"), NIC: nicID}}
	for i := 0; i < extra; i++ {
		routes = append(routes, tcpip.Route{
			Destination: netip.MustParsePrefix(fmt.Sprintf("172.16.%d.0/24", i)),
			Gateway:     netip.MustParseAddr("10.0.0.1"),
			NIC:         nicID,
		})
	}
	return append(routes, tcpip.Route{
		Destination: netip.MustParsePrefix("0.0.0.0/0"),
		Gateway:     netip.MustParseAddr("10.0.0.1"),
		NIC:         nicID,
	})
}

func benchFindRoute(b *testing.B, s *stack.Stack, proto tcpip.NetworkProtocolNumber, dst netip.Addr) {
	b.ReportAllocs()
	if r, err := s.FindRoute(0, netip.Addr{}, dst, proto, false); err != nil {
		b.Fatalf("FindRoute: %v", err)
	} else {
		r.Release()
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r, err := s.FindRoute(0, netip.Addr{}, dst, proto, false)
		if err != nil {
			b.Fatalf("FindRoute: %v", err)
		}
		r.Release()
	}
}

func BenchmarkFindRoute(b *testing.B) {
	dst4 := netip.MustParseAddr("192.0.2.1")
	for _, tc := range []struct {
		name  string
		extra int
	}{{"v4/default", 0}, {"v4/16-specific-first", 16}} {
		b.Run(tc.name, func(b *testing.B) {
			s := newStack(b, channel.New(1, 1500, ""), netip.MustParsePrefix("10.0.0.2/24"), header.IPv4ProtocolNumber, v4Routes(tc.extra))
			benchFindRoute(b, s, header.IPv4ProtocolNumber, dst4)
		})
	}
	b.Run("v6/default", func(b *testing.B) {
		routes := []tcpip.Route{
			{Destination: netip.MustParsePrefix("fd00::/64"), NIC: nicID},
			{Destination: netip.MustParsePrefix("::/0"), Gateway: netip.MustParseAddr("fd00::1"), NIC: nicID},
		}
		s := newStack(b, channel.New(1, 1500, ""), netip.MustParsePrefix("fd00::2/64"), header.IPv6ProtocolNumber, routes)
		benchFindRoute(b, s, header.IPv6ProtocolNumber, netip.MustParseAddr("2001:db8::1"))
	})
}

// BenchmarkUDPSendTo times an unconnected UDP write, which does one FindRoute.
func BenchmarkUDPSendTo(b *testing.B) {
	ep := channel.New(4096, 1500, "")
	s := newStack(b, ep, netip.MustParsePrefix("10.0.0.2/24"), header.IPv4ProtocolNumber, v4Routes(0))
	var wq waiter.Queue
	e, err := s.NewEndpoint(udp.ProtocolNumber, header.IPv4ProtocolNumber, &wq)
	if err != nil {
		b.Fatalf("NewEndpoint: %v", err)
	}
	defer e.Close()
	payload := make([]byte, 64)
	opts := tcpip.WriteOptions{To: &tcpip.FullAddress{Addr: netip.MustParseAddr("192.0.2.1"), Port: 9}}
	write := func() {
		if _, err := e.Write(bytes.NewReader(payload), opts); err != nil {
			b.Fatalf("Write: %v", err)
		}
	}
	write()
	ep.Drain()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		write()
		if i%1024 == 1023 {
			ep.Drain()
		}
	}
}
