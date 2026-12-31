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
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// upstreamNoPanic runs f and fails t with the panic text if f panics. It
// returns false after a panic: the stack may then hold locks, so the caller must
// not tear it down.
func upstreamNoPanic(t *testing.T, what string, f func()) (ok bool) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%s panicked: %v", what, r)
			ok = false
		}
	}()
	f()
	return true
}

var (
	rejectLocalAddr  = netip.AddrFrom4([4]byte{10, 0, 0, 1})
	rejectRemoteAddr = netip.AddrFrom4([4]byte{10, 0, 0, 2})
)

// makeTCP4 builds an IPv4 TCP SYN of pktSize bytes (IP and TCP headers only)
// with the given DataOffset in bytes and a checksum that is valid for a bare
// header; the checksum is zeroed if zeroChecksum.
func makeTCP4(pktSize int, dataOffset uint8, zeroChecksum bool) *stack.PacketBuffer {
	b := make([]byte, pktSize)
	tcpHdr := header.TCP(b[header.IPv4MinimumSize:])
	tcpHdr.Encode(&header.TCPFields{
		SrcPort:    1234,
		DstPort:    80,
		SeqNum:     100,
		DataOffset: dataOffset,
		Flags:      header.TCPFlagSyn,
	})
	if zeroChecksum {
		tcpHdr.SetChecksum(0)
	} else {
		xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, rejectRemoteAddr, rejectLocalAddr, header.TCPMinimumSize)
		tcpHdr.SetChecksum(^tcpHdr.CalculateChecksum(xsum))
	}
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(pktSize),
		ID:          1,
		TTL:         48,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     rejectRemoteAddr,
		DstAddr:     rejectLocalAddr,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	return stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
}

// TestRejectTCPResetDataOffset ports upstream 65029521d: REJECT with
// tcp-reset on a packet whose TCP DataOffset is out of range must not panic
// and must not reply (ADR 0087 R5). Linux replies to some of these; the fork
// follows upstream and drops them.
func TestRejectTCPResetDataOffset(t *testing.T) {
	for _, tc := range []struct {
		name         string
		dataOffset   uint8
		zeroChecksum bool
		// rxChecksum is whether the link validates the checksum: without it
		// the stack verifies the checksum itself, which is the path that used
		// to slice the header to DataOffset.
		rxChecksum bool
		wantReset  bool
	}{
		{name: "valid header", dataOffset: header.TCPMinimumSize, rxChecksum: true, wantReset: true},
		{name: "DataOffset exceeds packet", dataOffset: header.TCPHeaderMaximumSize, zeroChecksum: true},
		{name: "DataOffset exceeds packet, link validated checksum", dataOffset: header.TCPHeaderMaximumSize, zeroChecksum: true, rxChecksum: true},
		{name: "DataOffset too small", dataOffset: header.TCPMinimumSize - 4, zeroChecksum: true, rxChecksum: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := stack.New(stack.Options{
				NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
				TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
			})
			panicked := false
			defer func() {
				if !panicked {
					s.Destroy()
				}
			}()
			ep := channel.New(1, 1500, "")
			if tc.rxChecksum {
				ep.LinkEPCapabilities = stack.CapabilityRXChecksumOffload
			}
			if err := s.CreateNIC(1, ep); err != nil {
				t.Fatalf("CreateNIC: %v", err)
			}
			addr := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: netip.PrefixFrom(rejectLocalAddr, 24)}
			if err := s.AddProtocolAddress(1, addr, stack.AddressProperties{}); err != nil {
				t.Fatalf("AddProtocolAddress: %v", err)
			}
			// The reset goes back to the on-link sender.
			s.SetRouteTable([]tcpip.Route{{Destination: netip.PrefixFrom(rejectLocalAddr, 24).Masked(), NIC: 1}})

			ipt := s.IPTables()
			filter := ipt.GetTable(stack.FilterID, false /* ipv6 */)
			idx := filter.BuiltinChains[stack.Input]
			filter.Rules[idx].Target = &stack.RejectIPv4Target{
				Handler:    s.NetworkProtocolInstance(ipv4.ProtocolNumber).(stack.RejectIPv4WithHandler),
				RejectWith: stack.RejectIPv4WithTCPReset,
			}
			// Keep the packet from being dropped by the next rule.
			filter.Rules[idx+1].Target = &stack.AcceptTarget{}
			ipt.ForceReplaceTable(stack.FilterID, filter, false /* ipv6 */)

			pkt := makeTCP4(header.IPv4MinimumSize+header.TCPMinimumSize, tc.dataOffset, tc.zeroChecksum)
			defer pkt.DecRef()
			pkt.RXChecksumValidated = tc.rxChecksum
			if !upstreamNoPanic(t, "REJECT tcp-reset", func() {
				ep.InjectInbound(header.IPv4ProtocolNumber, pkt)
			}) {
				panicked = true
				return
			}

			rst := ep.Read()
			if rst != nil {
				defer rst.DecRef()
			}
			if got := rst != nil; got != tc.wantReset {
				t.Fatalf("got reset = %t, want %t", got, tc.wantReset)
			}
			if rst != nil {
				payload := stack.PayloadSince(rst.NetworkHeader())
				defer payload.Release()
				b := payload.AsSlice()
				if len(b) < header.IPv4MinimumSize+header.TCPMinimumSize {
					t.Fatalf("reset is %d bytes", len(b))
				}
				flags := header.TCP(b[header.IPv4MinimumSize:]).Flags()
				if want := header.TCPFlagRst | header.TCPFlagAck; flags != want {
					t.Errorf("reset flags = %v, want %v", flags, want)
				}
			}
		})
	}
}
