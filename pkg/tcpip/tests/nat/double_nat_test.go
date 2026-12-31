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
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/rand"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/nftables"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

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

func legacyHook(h stack.NFHook) stack.Hook {
	switch h {
	case stack.NFPrerouting:
		return stack.Prerouting
	case stack.NFInput:
		return stack.Input
	case stack.NFOutput:
		return stack.Output
	}
	return stack.Postrouting
}

// insertNATRule inserts a rule at the start of the table's chain for hook, so a
// rule that does not match falls through to the chain's own accept.
func insertNATRule(tbl stack.Table, hook stack.Hook, rule stack.Rule) stack.Table {
	idx := tbl.BuiltinChains[hook]
	rules := append([]stack.Rule{}, tbl.Rules[:idx]...)
	rules = append(rules, rule)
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
	return tbl
}

func runHook(hook stack.NFHook, it *stack.IPTables, nf *nftables.NFTables, pkt *stack.PacketBuffer, af stack.AddressFamily) (iptOK, nftOK bool) {
	switch hook {
	case stack.NFPrerouting:
		return it.CheckPrerouting(pkt, nil, ""), nf.CheckPrerouting(pkt, nil, af)
	case stack.NFInput:
		return it.CheckInput(pkt, ""), nf.CheckInput(pkt, nil, af)
	case stack.NFOutput:
		return it.CheckOutput(pkt, nil, ""), nf.CheckOutput(pkt, nil, 0, af)
	case stack.NFPostrouting:
		return it.CheckPostrouting(pkt, nil, nil, ""), nf.CheckPostrouting(pkt, nil, 0, af)
	}
	panic("unexpected hook")
}

func addrs(pkt *stack.PacketBuffer, v6 bool) (src, dst tcpip.Address) {
	if v6 {
		h := header.IPv6(pkt.NetworkHeader().Slice())
		return h.SourceAddress(), h.DestinationAddress()
	}
	h := header.IPv4(pkt.NetworkHeader().Slice())
	return h.SourceAddress(), h.DestinationAddress()
}

// TestIPTablesThenNFTablesNAT drives packets through a stack whose legacy NAT
// table was replaced (always ACCEPT, no NAT rule) and whose nftables has NAT
// base chains, calling iptables then nftables at each hook as ipv4.go and
// ipv6.go do. A packet must not be NATed twice (that used to panic with
// "packet already had NAT"), and a real nftables NAT rule must not be shadowed
// by the legacy table's no-op NAT.
func TestIPTablesThenNFTablesNAT(t *testing.T) {
	nftables.EnableNFTables()
	pairs := []struct {
		name          string
		first, second stack.NFHook
	}{
		{"local-in", stack.NFPrerouting, stack.NFInput},
		{"local-out", stack.NFOutput, stack.NFPostrouting},
	}
	for _, pair := range pairs {
		// Where the rule lives: dnat at the first hook, snat at the second.
		for _, mode := range []string{"empty", "dnat", "snat"} {
			// The legacy NAT table has no NAT rule, a NAT rule that matches the
			// packet (it must win), or one that does not (nftables must win).
			for _, legacy := range []string{"none", "match", "nomatch"} {
				if mode == "empty" && legacy != "none" {
					continue
				}
				for _, v6 := range []bool{false, true} {
					for _, proto := range []tcpip.TransportProtocolNumber{header.TCPProtocolNumber, header.UDPProtocolNumber} {
						name := fmt.Sprintf("%s/%s/legacy=%s/v6=%t/proto=%d", pair.name, mode, legacy, v6, proto)
						t.Run(name, func(t *testing.T) {
							stk := stack.New(stack.Options{})
							// Replacing any legacy table turns iptables on.
							it := stk.IPTables()
							var legacyAddr tcpip.Address
							for _, ipv6 := range []bool{false, true} {
								tbl := it.GetTable(stack.NATID, ipv6)
								if legacy != "none" && ipv6 == v6 {
									filter, netProto := stack.EmptyFilter4(), header.IPv4ProtocolNumber
									legacyAddr = tcpip.AddrFrom4([4]byte{10, 7, 7, 7})
									if ipv6 {
										filter, netProto = stack.EmptyFilter6(), header.IPv6ProtocolNumber
										legacyAddr = tcpip.AddrFrom16([16]byte{0: 0xfd, 14: 0x77, 15: 0x77})
									}
									if legacy == "nomatch" {
										filter.Dst = tcpip.AddrFrom4([4]byte{10, 77, 77, 77})
										if ipv6 {
											filter.Dst = tcpip.AddrFrom16([16]byte{0: 0xfd, 15: 0x77})
										}
										filter.DstMask = netip.MustParseAddr("255.255.255.255")
										if ipv6 {
											filter.DstMask = netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
										}
									}
									var target stack.Target = &stack.DNATTarget{Addr: legacyAddr, NetworkProtocol: netProto, ChangeAddress: true}
									hook := pair.first
									if mode == "snat" {
										target = &stack.SNATTarget{Addr: legacyAddr, NetworkProtocol: netProto, ChangeAddress: true}
										hook = pair.second
									}
									tbl = insertNATRule(tbl, legacyHook(hook), stack.Rule{Filter: filter, Target: target})
								}
								it.ForceReplaceTable(stack.NATID, tbl, ipv6)
							}

							nf := nftables.NewNFTables(stk, tcpip.NewStdClock(), rand.RNGFrom(rand.Reader))
							tab, err := nf.AddTable(stack.Inet, "netavark", false)
							if err != nil {
								t.Fatalf("AddTable: %v", err)
							}
							var wantAddr tcpip.Address
							rewrittenDst, rewrittenSrc := false, false
							for _, hook := range []stack.NFHook{pair.first, pair.second} {
								prio, err := nftables.NewStandardPriority("filter", stack.Inet, hook)
								if err != nil {
									t.Fatalf("NewStandardPriority: %v", err)
								}
								info := &nftables.BaseChainInfo{BcType: nftables.BaseChainTypeNat, Hook: hook, Priority: prio}
								chain, err := nf.AddChainToTable(tab, fmt.Sprintf("nat%d", hook), info, "", false, 0, nil, linux.NF_ACCEPT)
								if err != nil {
									t.Fatalf("AddChainToTable: %v", err)
								}
								dnat := hook == pair.first
								if mode == "empty" || (mode == "dnat") != dnat {
									continue
								}
								if v6 {
									wantAddr = tcpip.AddrFrom16([16]byte{0: 0xfd, 14: 0x99, 15: 0x99})
								} else {
									wantAddr = tcpip.AddrFrom4([4]byte{10, 9, 9, 9})
								}
								addNATRule(t, nf, tab, chain, v6, dnat, wantAddr.AsSlice())
								rewrittenDst, rewrittenSrc = dnat, !dnat
							}
							// Conntrack starts at commit since upstream 325c756d1.
							nf.InitConnTrackIfNeeded()
							stk.SetNFTables(nf)
							stk.SetNFTablesConfigured(true)

							af := stack.IP
							if v6 {
								af = stack.IP6
							}
							// Two packets of one flow: the second one finds the
							// connection already bound.
							var fwdSrc, fwdDst, lastSrc, lastDst tcpip.Address
							for n := 1; n <= 2; n++ {
								pkt := makeL4Packet(v6, proto, false, tcpip.Address{}, tcpip.Address{})
								origSrc, origDst := addrs(pkt, v6)
								fwdSrc, fwdDst = origSrc, origDst
								for _, hook := range []stack.NFHook{pair.first, pair.second} {
									func() {
										defer func() {
											if r := recover(); r != nil {
												t.Fatalf("packet %d hook %d: panic: %v", n, hook, r)
											}
										}()
										if iptOK, nftOK := runHook(hook, it, nf, pkt, af); !iptOK || !nftOK {
											t.Fatalf("packet %d hook %d: dropped (iptables ok=%t, nftables ok=%t)", n, hook, iptOK, nftOK)
										}
									}()
								}
								src, dst := addrs(pkt, v6)
								wantSrc, wantDst := origSrc, origDst
								if legacy == "match" {
									wantAddr = legacyAddr
								}
								if rewrittenDst {
									wantDst = wantAddr
								}
								if rewrittenSrc {
									wantSrc = wantAddr
								}
								if src != wantSrc || dst != wantDst {
									t.Errorf("packet %d: src=%v dst=%v, want src=%v dst=%v", n, src, dst, wantSrc, wantDst)
								}
								lastSrc, lastDst = src, dst
								pkt.DecRef()
							}

							// The reply comes back through the other pair of hooks
							// and must be de-NATed to the original addresses.
							replyHooks := []stack.NFHook{stack.NFPrerouting, stack.NFInput}
							if pair.first == stack.NFPrerouting {
								replyHooks = []stack.NFHook{stack.NFOutput, stack.NFPostrouting}
							}
							rpkt := makeL4Packet(v6, proto, true, lastSrc, lastDst)
							for _, hook := range replyHooks {
								func() {
									defer func() {
										if r := recover(); r != nil {
											t.Fatalf("reply hook %d: panic: %v", hook, r)
										}
									}()
									if iptOK, nftOK := runHook(hook, it, nf, rpkt, af); !iptOK || !nftOK {
										t.Fatalf("reply hook %d: dropped (iptables ok=%t, nftables ok=%t)", hook, iptOK, nftOK)
									}
								}()
							}
							rsrc, rdst := addrs(rpkt, v6)
							if rsrc != fwdDst || rdst != fwdSrc {
								t.Errorf("reply: src=%v dst=%v, want src=%v dst=%v", rsrc, rdst, fwdDst, fwdSrc)
							}
							rpkt.DecRef()
						})
					}
				}
			}
		}
	}
}
