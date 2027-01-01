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

package tcpip

import (
	"reflect"
	"time"

	"gvisor.dev/gvisor/pkg/log"
)

// A Defect is a state the netstack treats as impossible but that guest input
// can reach through a composition bug (ADR 0087). The code drops or refuses
// instead of panicking and calls Hit, which counts the event and logs it.
// Behaviour that Linux also has (an ICMP error, a refused install) is not a
// defect.
type Defect struct {
	StatCounter

	name string
	log  log.Logger
}

// Hit records one occurrence. Call it only on the drop or refuse branch, never
// on the path that is taken for valid traffic.
func (d *Defect) Hit(format string, v ...any) {
	d.Increment()
	// The logger rate-limits per defect, so a noisy site cannot hide another
	// one's first line.
	d.log.Warningf("netstack defect "+d.name+" (%d so far): "+format, append([]any{d.Value()}, v...)...)
}

// Name returns the site name, as in the /netstack/defects/<name> metric.
func (d *Defect) Name() string { return d.name }

// DefectStats has one Defect per site. A field's `defect` tag is the site
// name; the comment says which state it is and what Linux does.
type DefectStats struct {
	// NATRebind: a packet that already had NAT bound in this direction reached
	// NAT again. Linux: nf_nat_setup_info WARN_ON, NF_DROP.
	NATRebind Defect `defect:"nat_rebind"`

	// NFTJumpBudget: an nftables jump or goto chain went past the 16-level
	// budget at run time. Commit validation (nft_chain_validate) refuses such
	// rulesets, so only a validation bug can reach it. Linux: -EMLINK at
	// commit; the packet is dropped here.
	NFTJumpBudget Defect `defect:"nft_jump_budget"`

	// IPv4ForwardingError, IPv6ForwardingError: forwarding failed with an
	// error that no Linux path produces. The packet is dropped.
	IPv4ForwardingError Defect `defect:"ipv4_forwarding_error"`
	IPv6ForwardingError Defect `defect:"ipv6_forwarding_error"`

	// NATAddressFamily: ConfigureNAT was given an address of the other family
	// than the connection. Linux rejects it at rule install; the packet is
	// dropped here.
	NATAddressFamily Defect `defect:"nat_address_family"`

	// PacketMMapVersion: a packet-mmap endpoint has a TPACKET version other
	// than V1 or V2 (setsockopt(PACKET_VERSION) validates it). Init refuses with
	// EINVAL; marshalFrameHeader leaves the frame header unwritten.
	PacketMMapVersion Defect `defect:"packetmmap_version"`

	// RejectWith: a REJECT target carries a reject type the protocol does not
	// know (the iptables parsers map only known types). No packet is sent.
	RejectWith Defect `defect:"reject_with"`

	// NFTBitwiseOp, NFTByteorderOp, NFTCmpOp, NFTMetaKey, NFTRangeOp and
	// NFTRouteKey: String of an nftables operator or key the parsers never
	// build. The text says "invalid".
	NFTBitwiseOp   Defect `defect:"nft_bitwise_op"`
	NFTByteorderOp Defect `defect:"nft_byteorder_op"`
	NFTCmpOp       Defect `defect:"nft_cmp_op"`
	NFTMetaKey     Defect `defect:"nft_meta_key"`
	NFTRangeOp     Defect `defect:"nft_range_op"`
	NFTRouteKey    Defect `defect:"nft_route_key"`

	// NFTHookVerdict: hook evaluation ended in a verdict that is not accept,
	// drop, continue or return. The packet is dropped.
	NFTHookVerdict Defect `defect:"nft_hook_verdict"`

	// NFTFamily: an nftables table has an address family the netlink parser
	// never creates. Dumps report NFPROTO_UNSPEC.
	NFTFamily Defect `defect:"nft_family"`

	// NFTChainType: a base chain has a type the netlink parser never creates.
	// Its name reads "invalid".
	NFTChainType Defect `defect:"nft_chain_type"`

	// NFTPriorityName: the name of a non-standard priority was asked for. The
	// empty string is returned.
	NFTPriorityName Defect `defect:"nft_priority_name"`

	// IPTNATHook: iptables NAT or nftables NAT ran at the forward hook or at an
	// unknown hook. The packet is marked for the drop (Linux: not reachable).
	IPTNATHook Defect `defect:"nat_hook"`

	// IPTVerdict: an iptables target, underflow or chain returned a verdict the
	// traversal does not know. The packet is dropped.
	IPTVerdict Defect `defect:"ipt_verdict"`

	// IPTTargetProtocol: a NAT target ran on a packet of another network
	// protocol than the one it was installed for. The packet is dropped.
	IPTTargetProtocol Defect `defect:"ipt_target_protocol"`

	// IPTFilterAddr: an IPHeaderFilter has an address that is neither IPv4 nor
	// IPv6. The protocol is reported as 0, which no packet matches.
	IPTFilterAddr Defect `defect:"ipt_filter_addr"`

	// NetlinkAttrTooLarge: a netlink dump (nftables rule, set, set element or
	// verdict data) would need an attribute over 65535 bytes. The attribute
	// length is 16 bits, so Linux's nla_put fails and the dump returns
	// EMSGSIZE; so do we. Names, user data and xt info are capped on input like
	// Linux, so this is a composition bug if it happens.
	NetlinkAttrTooLarge Defect `defect:"netlink_attr_too_large"`

	// IPTHook: an iptables target or header filter ran at a hook the stack
	// does not define (hooks are the stack's own constants). The packet is
	// dropped, or the filter does not match.
	IPTHook Defect `defect:"ipt_hook"`

	// IPTMatchProtocol: an iptables header filter saw a packet that is neither
	// IPv4 nor IPv6 (only those protocols run the hooks). It does not match.
	IPTMatchProtocol Defect `defect:"ipt_match_protocol"`
}

// Defects holds the netstack's defect counters.
var Defects DefectStats

var defectList []*Defect

func init() {
	v := reflect.ValueOf(&Defects).Elem()
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		d := v.Field(i).Addr().Interface().(*Defect)
		d.name = t.Field(i).Tag.Get("defect")
		if d.name == "" {
			panic("tcpip.DefectStats field " + t.Field(i).Name + " has no defect tag")
		}
		d.log = log.BasicRateLimitedLogger(time.Minute)
		defectList = append(defectList, d)
	}
}

// ForEach calls f for every defect.
func (s *DefectStats) ForEach(f func(*Defect)) {
	for _, d := range defectList {
		f(d)
	}
}

// Total returns the sum of all defect counters.
func (s *DefectStats) Total() uint64 {
	var n uint64
	s.ForEach(func(d *Defect) { n += d.Value() })
	return n
}
