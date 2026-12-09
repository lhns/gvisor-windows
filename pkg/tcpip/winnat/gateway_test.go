// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

package winnat

import (
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// fromGuest must not accept the demuxer's fallback to a listener: a gateway
// flow from 10.0.2.15:P, where only a guest listener holds P, is not the guest's
// own connection (ADR 0057). This does not depend on what source port a
// masquerade keeps.
func TestFromGuestExactMatch(t *testing.T) {
	n, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	s := NewStack(nil)
	defer s.Close()
	if err := n.AttachGuest(s); err != nil {
		t.Fatal(err)
	}
	const port = 47391
	l, err := gonet.ListenTCP(s, tcpip.FullAddress{Port: port}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	id := stack.TransportEndpointID{Local: netip.AddrPortFrom(GatewayIP, 80), Remote: netip.AddrPortFrom(GuestIP, port)}
	gid := stack.TransportEndpointID{Local: id.Remote, Remote: id.Local}
	if s.FindTransportEndpoint(ipv4.ProtocolNumber, tcp.ProtocolNumber, gid, n.guestNIC) == nil {
		t.Fatal("the demuxer did not fall back to the listener, so this test no longer covers the exact match")
	}
	if n.fromGuest(id) {
		t.Fatal("a flow from a guest listener's port counted as the guest's own connection")
	}
	other := stack.TransportEndpointID{Local: id.Local, Remote: netip.AddrPortFrom(GuestIP, port+1)}
	if n.fromGuest(other) {
		t.Fatal("a flow with no guest endpoint counted as the guest's own connection")
	}
}
