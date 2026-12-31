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
	"encoding/binary"
	"fmt"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/rand"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/defecttest"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/nftables"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// The helpers below are copied from pkg/tcpip/tests/nat (the fork has no shared
// test utilities).

// makeL4Packet builds a checksummed TCP or UDP packet over IPv4 or IPv6. The
// reply of a forward packet with addresses fwdSrc and fwdDst has them swapped;
// a forward packet passes the zero Address twice and gets default ones.
func makeL4Packet(v6 bool, proto tcpip.TransportProtocolNumber, reply bool, fwdSrc, fwdDst tcpip.Address) *stack.PacketBuffer {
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
	sport, dport := uint16(1234), uint16(80)
	if proto == header.UDPProtocolNumber {
		dport = 53
	}
	if reply {
		src, dst = fwdDst, fwdSrc
		sport, dport = dport, sport
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: netLen + l4Len})
	pkt.TransportProtocolNumber = proto
	l4 := pkt.TransportHeader().Push(l4Len)
	if proto == header.TCPProtocolNumber {
		hdr := header.TCP(l4)
		hdr.Encode(&header.TCPFields{SrcPort: sport, DstPort: dport, SeqNum: 1, DataOffset: header.TCPMinimumSize, Flags: header.TCPFlagAck, WindowSize: 100})
		hdr.SetChecksum(^hdr.CalculateChecksum(header.PseudoHeaderChecksum(proto, src, dst, uint16(l4Len))))
	} else {
		hdr := header.UDP(l4)
		hdr.Encode(&header.UDPFields{SrcPort: sport, DstPort: dport, Length: uint16(l4Len)})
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

// nla encodes one netlink attribute.
func nla(typ uint16, payload []byte) []byte {
	l := 4 + len(payload)
	b := binary.NativeEndian.AppendUint16(nil, uint16(l))
	b = binary.NativeEndian.AppendUint16(b, typ)
	b = append(b, payload...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func be32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

// addNATRule appends "<reg1> = addr; snat/dnat to reg1" to the chain.
func addNATRule(t *testing.T, nf *nftables.NFTables, tab *nftables.Table, chain *nftables.Chain, v6 bool, dnat bool, addr []byte) {
	t.Helper()
	family := uint32(linux.NFPROTO_IPV4)
	if v6 {
		family = linux.NFPROTO_IPV6
	}
	natType := uint32(0)
	if dnat {
		natType = 1
	}
	data := nla(linux.NFTA_DATA_VALUE, addr)
	imm := append(nla(linux.NFTA_IMMEDIATE_DREG, be32(linux.NFT_REG_1)), nla(linux.NFTA_IMMEDIATE_DATA, data)...)
	nat := nla(linux.NFTA_NAT_TYPE, be32(natType))
	nat = append(nat, nla(linux.NFTA_NAT_FAMILY, be32(family))...)
	nat = append(nat, nla(linux.NFTA_NAT_REG_ADDR_MIN, be32(linux.NFT_REG_1))...)

	rule := &nftables.Rule{}
	for _, e := range []nftables.ExprInfo{
		{ExprName: "immediate", ExprData: nlmsg.AttrsView(imm)},
		{ExprName: "nat", ExprData: nlmsg.AttrsView(nat)},
	} {
		if err := rule.AddOpFromExprInfo(nf, tab, e); err != nil {
			t.Fatalf("AddOpFromExprInfo(%s): %v", e.ExprName, err)
		}
	}
	if err := chain.RegisterRule(rule, -1); err != nil {
		t.Fatalf("RegisterRule: %v", err)
	}
}

// natStack is a stack with the legacy NAT table turned on (so iptables runs)
// and, as asked, a legacy DNAT rule at PREROUTING and an nftables DNAT chain.
func natStack(t *testing.T, v6, legacyDNAT, nftDNAT bool) (*stack.IPTables, *nftables.NFTables, stack.AddressFamily) {
	t.Helper()
	nftables.EnableNFTables()
	stk := stack.New(stack.Options{})
	it := stk.IPTables()
	for _, ipv6 := range []bool{false, true} {
		tbl := it.GetTable(stack.NATID, ipv6)
		if legacyDNAT && ipv6 == v6 {
			filter, netProto, addr := stack.EmptyFilter4(), header.IPv4ProtocolNumber, tcpip.AddrFrom4([4]byte{10, 7, 7, 7})
			if ipv6 {
				filter, netProto, addr = stack.EmptyFilter6(), header.IPv6ProtocolNumber, tcpip.AddrFrom16([16]byte{0: 0xfd, 14: 0x77, 15: 0x77})
			}
			idx := tbl.BuiltinChains[stack.Prerouting]
			rules := append([]stack.Rule{}, tbl.Rules[:idx]...)
			rules = append(rules, stack.Rule{Filter: filter, Target: &stack.DNATTarget{Addr: addr, NetworkProtocol: netProto, ChangeAddress: true}})
			rules = append(rules, tbl.Rules[idx:]...)
			tbl.Rules = rules
			for h := range tbl.BuiltinChains {
				if tbl.BuiltinChains[h] != stack.HookUnset && tbl.BuiltinChains[h] > idx {
					tbl.BuiltinChains[h]++
				}
				if tbl.Underflows[h] != stack.HookUnset && tbl.Underflows[h] >= idx {
					tbl.Underflows[h]++
				}
			}
		}
		it.ForceReplaceTable(stack.NATID, tbl, ipv6)
	}

	nf := nftables.NewNFTables(stk, tcpip.NewStdClock(), rand.RNGFrom(rand.Reader))
	tab, err := nf.AddTable(stack.Inet, "t", false)
	if err != nil {
		t.Fatalf("AddTable: %v", err)
	}
	prio, err := nftables.NewStandardPriority("filter", stack.Inet, stack.NFPrerouting)
	if err != nil {
		t.Fatalf("NewStandardPriority: %v", err)
	}
	info := &nftables.BaseChainInfo{BcType: nftables.BaseChainTypeNat, Hook: stack.NFPrerouting, Priority: prio}
	chain, err := nf.AddChainToTable(tab, "prerouting", info, "", false, 0, nil, linux.NF_ACCEPT)
	if err != nil {
		t.Fatalf("AddChainToTable: %v", err)
	}
	af := stack.IP
	if v6 {
		af = stack.IP6
	}
	if nftDNAT {
		addr := tcpip.AddrFrom4([4]byte{10, 9, 9, 9})
		if v6 {
			addr = tcpip.AddrFrom16([16]byte{0: 0xfd, 14: 0x99, 15: 0x99})
		}
		addNATRule(t, nf, tab, chain, v6, true, addr.AsSlice())
	}
	// Conntrack starts at commit since upstream 325c756d1, as the Sentry does.
	nf.InitConnTrackIfNeeded()
	stk.SetNFTables(nf)
	stk.SetNFTablesConfigured(true)
	return it, nf, af
}

// expectRebind runs f, which must not panic, and checks the NATRebind defect was
// hit exactly once and the packet is marked for the drop.
func expectRebind(t *testing.T, pkt *stack.PacketBuffer, f func()) {
	t.Helper()
	grew := defecttest.Expect(t, &tcpip.Defects.NATRebind, func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("panic: %v", r)
			}
		}()
		f()
	})
	if grew != 1 {
		t.Errorf("nat_rebind defect hit %d times, want 1", grew)
	}
	if !pkt.NATRebound() {
		t.Error("the packet is not marked for the drop")
	}
}

// TestNATRebind (R1, ADR 0087): NAT reaching a packet that already had NAT in
// that direction is dropped and counted, as Linux's nf_nat_setup_info does
// (WARN_ON, NF_DROP). Since the iptables-first order of ADR-fix f789a7d07 it
// cannot happen in normal operation, so the packets here are driven through the
// hooks in the wrong order.
func TestNATRebind(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		for _, proto := range []tcpip.TransportProtocolNumber{header.TCPProtocolNumber, header.UDPProtocolNumber} {
			name := fmt.Sprintf("v6=%t/proto=%d", v6, proto)

			// nftables NATs the packet, then NAT is applied again directly.
			t.Run(name+"/nft-then-nft", func(t *testing.T) {
				_, nf, af := natStack(t, v6, false, true)
				pkt := makeL4Packet(v6, proto, false, tcpip.Address{}, tcpip.Address{})
				defer pkt.DecRef()
				if !nf.CheckPrerouting(pkt, nil, af) || !pkt.IsNATDone(stack.DNAT) {
					t.Fatalf("setup: nftables did not DNAT the packet (done=%t)", pkt.IsNATDone(stack.DNAT))
				}
				expectRebind(t, pkt, func() { stack.NFTApplyNAT(pkt, stack.NFPrerouting, nil) })
			})

			// iptables NATs the packet, then nftables' NAT is applied to it.
			t.Run(name+"/ipt-then-nft", func(t *testing.T) {
				it, _, _ := natStack(t, v6, true, false)
				pkt := makeL4Packet(v6, proto, false, tcpip.Address{}, tcpip.Address{})
				defer pkt.DecRef()
				if !it.CheckPrerouting(pkt, nil, "") || !pkt.IsNATDone(stack.DNAT) {
					t.Fatalf("setup: iptables did not DNAT the packet (done=%t)", pkt.IsNATDone(stack.DNAT))
				}
				expectRebind(t, pkt, func() { stack.NFTApplyNAT(pkt, stack.NFPrerouting, nil) })
			})

			// nftables NATs the packet, then iptables' NAT table runs: it drops.
			t.Run(name+"/nft-then-ipt", func(t *testing.T) {
				it, nf, af := natStack(t, v6, false, true)
				pkt := makeL4Packet(v6, proto, false, tcpip.Address{}, tcpip.Address{})
				defer pkt.DecRef()
				if !nf.CheckPrerouting(pkt, nil, af) || !pkt.IsNATDone(stack.DNAT) {
					t.Fatalf("setup: nftables did not DNAT the packet (done=%t)", pkt.IsNATDone(stack.DNAT))
				}
				expectRebind(t, pkt, func() {
					if it.CheckPrerouting(pkt, nil, "") {
						t.Error("iptables accepted a packet that already had NAT, want drop")
					}
				})
			})
		}
	}
}
