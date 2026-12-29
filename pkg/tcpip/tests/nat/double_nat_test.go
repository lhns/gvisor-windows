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

package nat_test

import (
	"fmt"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/rand"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/nftables"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// makeL4Packet builds a checksummed TCP or UDP packet over IPv4 or IPv6.
func makeL4Packet(v6 bool, proto tcpip.TransportProtocolNumber) *stack.PacketBuffer {
	l4Len := header.UDPMinimumSize
	if proto == header.TCPProtocolNumber {
		l4Len = header.TCPMinimumSize
	}
	netLen := header.IPv4MinimumSize
	src := tcpip.AddrFrom4([4]byte{10, 0, 0, 1})
	dst := tcpip.AddrFrom4([4]byte{10, 0, 0, 2})
	if v6 {
		netLen = header.IPv6MinimumSize
		src = tcpip.AddrFrom16([16]byte{0: 0xfd, 15: 1})
		dst = tcpip.AddrFrom16([16]byte{0: 0xfd, 15: 2})
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: netLen + l4Len})
	pkt.TransportProtocolNumber = proto
	l4 := pkt.TransportHeader().Push(l4Len)
	if proto == header.TCPProtocolNumber {
		hdr := header.TCP(l4)
		hdr.Encode(&header.TCPFields{SrcPort: 1234, DstPort: 80, SeqNum: 1, DataOffset: header.TCPMinimumSize, Flags: header.TCPFlagAck, WindowSize: 100})
		hdr.SetChecksum(^hdr.CalculateChecksum(header.PseudoHeaderChecksum(proto, src, dst, uint16(l4Len))))
	} else {
		hdr := header.UDP(l4)
		hdr.Encode(&header.UDPFields{SrcPort: 1234, DstPort: 53, Length: uint16(l4Len)})
		hdr.SetChecksum(^hdr.CalculateChecksum(header.PseudoHeaderChecksum(proto, src, dst, uint16(l4Len))))
	}
	nh := pkt.NetworkHeader().Push(netLen)
	if v6 {
		header.IPv6(nh).Encode(&header.IPv6Fields{
			PayloadLength:     uint16(l4Len),
			TransportProtocol: proto,
			HopLimit:          64,
			SrcAddr:           src,
			DstAddr:           dst,
		})
		pkt.NetworkProtocolNumber = header.IPv6ProtocolNumber
	} else {
		ip := header.IPv4(nh)
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(netLen + l4Len),
			Protocol:    uint8(proto),
			TTL:         64,
			SrcAddr:     src,
			DstAddr:     dst,
		})
		ip.SetChecksum(^ip.CalculateChecksum())
		pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
	}
	return pkt
}

// TestIPTablesThenNFTablesNATSamePacket checks that a packet that went through
// a replaced legacy NAT table and then an nftables NAT base chain at the same
// hook, as ipv4.go and ipv6.go do, is not NATed twice. This used to panic with
// "packet already had NAT".
func TestIPTablesThenNFTablesNATSamePacket(t *testing.T) {
	hooks := []struct {
		name string
		hook stack.NFHook
		ipt  func(*stack.IPTables, *stack.PacketBuffer) bool
		nft  func(*nftables.NFTables, *stack.PacketBuffer, stack.AddressFamily) bool
	}{
		{"prerouting", stack.NFPrerouting,
			func(it *stack.IPTables, p *stack.PacketBuffer) bool { return it.CheckPrerouting(p, nil, "") },
			func(nf *nftables.NFTables, p *stack.PacketBuffer, af stack.AddressFamily) bool {
				return nf.CheckPrerouting(p, nil, af)
			}},
		{"input", stack.NFInput,
			func(it *stack.IPTables, p *stack.PacketBuffer) bool { return it.CheckInput(p, "") },
			func(nf *nftables.NFTables, p *stack.PacketBuffer, af stack.AddressFamily) bool {
				return nf.CheckInput(p, nil, af)
			}},
		{"output", stack.NFOutput,
			func(it *stack.IPTables, p *stack.PacketBuffer) bool { return it.CheckOutput(p, nil, "") },
			func(nf *nftables.NFTables, p *stack.PacketBuffer, af stack.AddressFamily) bool {
				return nf.CheckOutput(p, nil, 0, af)
			}},
		{"postrouting", stack.NFPostrouting,
			func(it *stack.IPTables, p *stack.PacketBuffer) bool { return it.CheckPostrouting(p, nil, nil, "") },
			func(nf *nftables.NFTables, p *stack.PacketBuffer, af stack.AddressFamily) bool {
				return nf.CheckPostrouting(p, nil, 0, af)
			}},
	}
	for _, h := range hooks {
		for _, v6 := range []bool{false, true} {
			for _, proto := range []tcpip.TransportProtocolNumber{header.TCPProtocolNumber, header.UDPProtocolNumber} {
				name := fmt.Sprintf("%s/v6=%t/proto=%d", h.name, v6, proto)
				t.Run(name, func(t *testing.T) {
					stk := stack.New(stack.Options{})
					// Replacing any legacy table turns iptables on.
					it := stk.IPTables()
					for _, ipv6 := range []bool{false, true} {
						it.ForceReplaceTable(stack.NATID, it.GetTable(stack.NATID, ipv6), ipv6)
					}

					nf := nftables.NewNFTables(stk, tcpip.NewStdClock(), rand.RNGFrom(rand.Reader))
					tab, err := nf.AddTable(stack.Inet, "netavark", false)
					if err != nil {
						t.Fatalf("AddTable: %v", err)
					}
					prio, err := nftables.NewStandardPriority("filter", stack.Inet, h.hook)
					if err != nil {
						t.Fatalf("NewStandardPriority: %v", err)
					}
					info := &nftables.BaseChainInfo{BcType: nftables.BaseChainTypeNat, Hook: h.hook, Priority: prio}
					if _, err := nf.AddChainToTable(tab, "nat", info, "", false, 0, nil, linux.NF_ACCEPT); err != nil {
						t.Fatalf("AddChainToTable: %v", err)
					}

					af := stack.IP
					if v6 {
						af = stack.IP6
					}
					pkt := makeL4Packet(v6, proto)
					defer pkt.DecRef()
					defer func() {
						if r := recover(); r != nil {
							t.Fatalf("panic: %v", r)
						}
					}()
					if !h.ipt(it, pkt) {
						t.Fatalf("iptables dropped the packet")
					}
					if !h.nft(nf, pkt, af) {
						t.Fatalf("nftables dropped the packet")
					}
				})
			}
		}
	}
}
