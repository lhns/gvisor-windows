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
	"fmt"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const (
	bridgePort1Addr  = tcpip.LinkAddress("\x02\x02\x03\x04\x05\x10")
	bridgePort2Addr  = tcpip.LinkAddress("\x02\x02\x03\x04\x05\x11")
	bridgeAddr       = tcpip.LinkAddress("\x02\x02\x03\x04\x05\x12")
	bridgeSrcAddr    = tcpip.LinkAddress("\x02\x02\x03\x04\x05\x15")
	bridgeNICID      = 13
	bridgePort1NICID = 11
	bridgePort2NICID = 12
)

// bridgeTap behaves like a TAP device: it reports Ethernet hardware and does
// not classify frames.
type bridgeTap struct {
	*channel.Endpoint
}

// ARPHardwareType implements stack.LinkEndpoint.ARPHardwareType.
func (bridgeTap) ARPHardwareType() header.ARPHardwareType { return header.ARPHardwareEther }

// newBridgeStack returns a stack with an empty bridge. The caller sets
// *panicked after a panic, which skips the teardown (the bridge lock may be
// held).
func newBridgeStack(t *testing.T, panicked *bool) (*stack.Stack, *stack.BridgeEndpoint) {
	t.Helper()
	br := stack.NewBridgeEndpoint(1500)
	br.SetLinkAddress(bridgeAddr)
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}})
	t.Cleanup(func() {
		if !*panicked {
			s.Destroy()
		}
	})
	if err := s.CreateNICWithOptions(bridgeNICID, br, stack.NICOptions{DeliverLinkPackets: true}); err != nil {
		t.Fatalf("CreateNICWithOptions(bridge): %v", err)
	}
	return s, br
}

// TestBridgeRejectsNonEthernetPort ports upstream f7a72b9a8: only Ethernet
// devices can be bridge ports; Linux fails with EINVAL for TUN, loopback and
// other types (ADR 0087 R6).
func TestBridgeRejectsNonEthernetPort(t *testing.T) {
	for _, tc := range []struct {
		name    string
		link    func() stack.LinkEndpoint
		wantErr bool
	}{
		{"headerless channel (TUN)", func() stack.LinkEndpoint { return channel.New(1, 1500, "") }, true},
		{"loopback", func() stack.LinkEndpoint { return loopback.New() }, true},
		{"TAP", func() stack.LinkEndpoint { return bridgeTap{channel.New(1, 1500, bridgePort1Addr)} }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := newBridgeStack(t, new(bool))
			if err := s.CreateNIC(bridgePort1NICID, tc.link()); err != nil {
				t.Fatalf("CreateNIC: %v", err)
			}
			err := s.SetNICCoordinator(bridgePort1NICID, bridgeNICID)
			if tc.wantErr {
				if _, ok := err.(*tcpip.ErrInvalidOptionValue); !ok {
					t.Fatalf("SetNICCoordinator = %v, want ErrInvalidOptionValue", err)
				}
			} else if err != nil {
				t.Fatalf("SetNICCoordinator = %v, want nil", err)
			}
		})
	}
}

// TestBridgeDropsShortLinkHeader ports upstream f7a72b9a8: a port that
// delivers a frame with a link header shorter than Ethernet must not take the
// bridge down; the frame is dropped (ADR 0087 R6).
func TestBridgeDropsShortLinkHeader(t *testing.T) {
	for _, n := range []int{0, header.EthernetMinimumSize - 1} {
		t.Run(fmt.Sprintf("%d bytes", n), func(t *testing.T) {
			panicked := false
			s, br := newBridgeStack(t, &panicked)
			ch1 := channel.New(1, 1500, bridgePort1Addr)
			ch2 := channel.New(1, 1500, bridgePort2Addr)
			t.Cleanup(func() {
				if !panicked {
					ch1.Close()
					ch2.Close()
				}
			})
			if err := s.CreateNIC(bridgePort1NICID, bridgeTap{ch1}); err != nil {
				t.Fatalf("CreateNIC(port1): %v", err)
			}
			if err := s.CreateNIC(bridgePort2NICID, bridgeTap{ch2}); err != nil {
				t.Fatalf("CreateNIC(port2): %v", err)
			}
			for _, id := range []tcpip.NICID{bridgePort1NICID, bridgePort2NICID} {
				if err := s.SetNICCoordinator(id, bridgeNICID); err != nil {
					t.Fatalf("SetNICCoordinator(%d): %v", id, err)
				}
			}
			addr := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, 1}), 24)}
			if err := s.AddProtocolAddress(bridgeNICID, addr, stack.AddressProperties{}); err != nil {
				t.Fatalf("AddProtocolAddress: %v", err)
			}

			frame := make([]byte, header.EthernetMinimumSize)
			header.Ethernet(frame).Encode(&header.EthernetFields{
				SrcAddr: bridgeSrcAddr,
				DstAddr: header.EthernetBroadcastAddress,
				Type:    header.IPv4ProtocolNumber,
			})
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				ReserveHeaderBytes: n,
				Payload:            buffer.MakeWithData(make([]byte, header.IPv4MinimumSize)),
			})
			defer pkt.DecRef()
			copy(pkt.LinkHeader().Push(n), frame)
			if !upstreamNoPanic(t, "bridge receive of a short link header", func() {
				ch1.InjectInbound(header.IPv4ProtocolNumber, pkt)
			}) {
				panicked = true
				return
			}

			if fwd := ch2.Read(); fwd != nil {
				fwd.DecRef()
				t.Error("frame was forwarded to port 2")
			}
			if e := br.FindFDBEntry(bridgeSrcAddr); e.PortLinkAddress() != "" {
				t.Errorf("bridge learned %s on port %s", bridgeSrcAddr, e.PortLinkAddress())
			}
		})
	}
}
