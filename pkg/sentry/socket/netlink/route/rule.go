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

package route

// FIB rule netlink (ADR 0082): RTM_NEWRULE, RTM_DELRULE and RTM_GETRULE. It
// follows Linux 6.6: net/core/fib_rules.c (fib_nl_newrule, fib_nl_delrule,
// fib_nl_dumprule, fib_nl2rule, fib_nl_fill_rule, rule_exists, rule_find,
// fib_default_rule_pref), net/ipv4/fib_rules.c (fib4_rule_configure,
// fib4_rule_compare, fib4_rule_fill) and net/ipv6/fib6_rules.c
// (fib6_rule_configure, fib6_rule_compare, fib6_rule_fill).
//
// The rules live in the tcpip stack (stack.RouteRule); this file only
// translates and applies the netlink semantics, inside Stack.UpdateRouteRules
// so that check and modification are atomic. struct fib_rule_hdr has the layout
// of struct rtmsg, so linux.RouteMessage carries it (Table, Protocol=res1,
// Scope=res2, Type=action).

import (
	"encoding/binary"
	"net/netip"
	"slices"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// attrMinLen is the minimum payload of the attributes fib_rule_policy checks
// (nla_policy lengths); a shorter one is ERANGE.
var attrMinLen = map[uint16]int{
	linux.FRA_PRIORITY:           4,
	linux.FRA_FWMARK:             4,
	linux.FRA_FLOW:               4,
	linux.FRA_TUN_ID:             8,
	linux.FRA_FWMASK:             4,
	linux.FRA_TABLE:              4,
	linux.FRA_SUPPRESS_PREFIXLEN: 4,
	linux.FRA_SUPPRESS_IFGROUP:   4,
	linux.FRA_GOTO:               4,
	linux.FRA_L3MDEV:             1,
	linux.FRA_UID_RANGE:          8,
	linux.FRA_PROTOCOL:           1,
	linux.FRA_IP_PROTO:           1,
	linux.FRA_SPORT_RANGE:        4,
	linux.FRA_DPORT_RANGE:        4,
}

// ruleAction maps an FR_ACT_* value to the stack's action.
func ruleAction(fr uint8) stack.RuleAction {
	switch fr {
	case linux.FR_ACT_TO_TBL:
		return stack.RuleToTable
	case linux.FR_ACT_GOTO:
		return stack.RuleGoto
	case linux.FR_ACT_NOP:
		return stack.RuleNop
	case linux.FR_ACT_BLACKHOLE:
		return stack.RuleBlackhole
	case linux.FR_ACT_UNREACHABLE:
		return stack.RuleUnreachable
	case linux.FR_ACT_PROHIBIT:
		return stack.RuleProhibit
	}
	// Linux stores any action number and answers EINVAL at lookup for the
	// unknown ones. The stack's lookup skips an action it does not know; the
	// number is kept (marked with the high bit) so that dumps report it.
	return stack.RuleAction(0x80 | fr&0x7f)
}

func frAction(a stack.RuleAction) uint8 {
	if a >= 0x80 {
		return uint8(a & 0x7f)
	}
	switch a {
	case stack.RuleGoto:
		return linux.FR_ACT_GOTO
	case stack.RuleNop:
		return linux.FR_ACT_NOP
	case stack.RuleBlackhole:
		return linux.FR_ACT_BLACKHOLE
	case stack.RuleUnreachable:
		return linux.FR_ACT_UNREACHABLE
	case stack.RuleProhibit:
		return linux.FR_ACT_PROHIBIT
	}
	return linux.FR_ACT_TO_TBL
}

// ruleTableID is the table number of r as netlink shows it: the stack calls
// table main 0.
func ruleTableID(r *stack.RouteRule) uint32 {
	if r.Action == stack.RuleToTable && r.Table == 0 {
		return linux.RT_TABLE_MAIN
	}
	return r.Table
}

func u32(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }

// attrString is the NUL-terminated string of an attribute payload.
func attrString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// requestTable is frh_get_table: FRA_TABLE, else the header's table.
func requestTable(hdr *linux.RouteMessage, tb map[uint16][]byte) uint32 {
	if v, ok := tb[linux.FRA_TABLE]; ok {
		return u32(v)
	}
	return uint32(hdr.Table)
}

// parseRuleMsg reads the fib_rule_hdr and attributes of a rule request
// (nlmsg_parse_deprecated with fib_rule_policy).
func parseRuleMsg(msg *nlmsg.Message) (linux.RouteMessage, map[uint16][]byte, *syserr.Error) {
	var hdr linux.RouteMessage
	attrs, ok := msg.GetData(&hdr)
	if !ok {
		return hdr, nil, syserr.ErrInvalidArgument
	}
	if hdr.Family != linux.AF_INET && hdr.Family != linux.AF_INET6 {
		return hdr, nil, syserr.ErrAddressFamilyNotSupported
	}
	tb := make(map[uint16][]byte)
	for !attrs.Empty() {
		ahdr, value, rest, ok := attrs.ParseFirst()
		if !ok {
			return hdr, nil, syserr.ErrInvalidArgument
		}
		attrs = rest
		t := ahdr.Type & 0x3fff
		if t == linux.FRA_UNSPEC || t > linux.FRA_MAX {
			continue
		}
		if n, ok := attrMinLen[t]; ok && len(value) < n {
			return hdr, nil, syserr.ErrRange
		}
		if t == linux.FRA_IIFNAME || t == linux.FRA_OIFNAME {
			if len(attrString(value)) > linux.IFNAMSIZ-1 {
				return hdr, nil, syserr.ErrRange
			}
		}
		tb[t] = value
	}
	return hdr, tb, nil
}

// unsupportedAttr names the attributes Linux accepts that this implementation
// does not.
func unsupportedAttr(tb map[uint16][]byte) (uint16, bool) {
	for _, t := range []uint16{linux.FRA_FLOW, linux.FRA_TUN_ID, linux.FRA_SUPPRESS_IFGROUP, linux.FRA_L3MDEV,
		linux.FRA_IP_PROTO, linux.FRA_SPORT_RANGE, linux.FRA_DPORT_RANGE} {
		if _, ok := tb[t]; ok {
			return t, true
		}
	}
	// suppress_prefixlen -1 is the default every dump reports, so a client
	// that echoes a dumped rule back sends it.
	if v, ok := tb[linux.FRA_SUPPRESS_PREFIXLEN]; ok && u32(v) != ^uint32(0) {
		return linux.FRA_SUPPRESS_PREFIXLEN, true
	}
	return 0, false
}

// defaultRulePref is fib_default_rule_pref: the priority of the second rule
// minus one, or 0.
func defaultRulePref(rules []stack.RouteRule) uint32 {
	if len(rules) > 1 && rules[1].Priority != 0 {
		return rules[1].Priority - 1
	}
	return 0
}

// ruleFromMsg is fib_nl2rule plus the family's address handling: the rule a
// request describes, with its default priority taken from rules.
func ruleFromMsg(hdr *linux.RouteMessage, tb map[uint16][]byte, rules []stack.RouteRule, del bool) (r stack.RouteRule, userPriority bool, err *syserr.Error) {
	addrSize := 4
	if hdr.Family == linux.AF_INET6 {
		addrSize = 16
	}
	prefix := func(attr uint16, plen uint8) (netip.Prefix, *syserr.Error) {
		if plen == 0 {
			return netip.Prefix{}, nil
		}
		a := tb[attr]
		if a == nil || int(plen) > addrSize*8 || len(a) != addrSize {
			return netip.Prefix{}, syserr.ErrInvalidArgument
		}
		addr, _ := netip.AddrFromSlice(a)
		return netip.PrefixFrom(addr, int(plen)), nil
	}
	if r.Src, err = prefix(linux.FRA_SRC, hdr.SrcLen); err != nil {
		return
	}
	if r.Dst, err = prefix(linux.FRA_DST, hdr.DstLen); err != nil {
		return
	}
	if a, bad := unsupportedAttr(tb); bad {
		log.Warningf("RTM_NEWRULE/DELRULE: unsupported attribute %d", a)
		return r, false, syserr.ErrNotSupported
	}

	if v, ok := tb[linux.FRA_PRIORITY]; ok {
		r.Priority = u32(v)
		userPriority = true
	} else {
		r.Priority = defaultRulePref(rules)
	}
	if v, ok := tb[linux.FRA_PROTOCOL]; ok {
		r.Protocol = v[0]
	}
	r.IIFName = attrString(tb[linux.FRA_IIFNAME])
	r.OIFName = attrString(tb[linux.FRA_OIFNAME])
	if v, ok := tb[linux.FRA_FWMARK]; ok {
		r.Mark = u32(v)
		if r.Mark != 0 {
			// Compatibility: all bits are compared unless a mask is given.
			r.MarkMask = ^uint32(0)
		}
	}
	if v, ok := tb[linux.FRA_FWMASK]; ok {
		r.MarkMask = u32(v)
	}
	r.Flags = hdr.Flags &^ linux.FIB_RULE_INVERT
	r.Invert = hdr.Flags&linux.FIB_RULE_INVERT != 0
	r.TOS = hdr.TOS

	table := requestTable(hdr, tb)
	act := ruleAction(hdr.Type)
	if del && hdr.Type == linux.FR_ACT_UNSPEC {
		// A delete request without an action matches any (frAction below).
		act = stack.RuleToTable
	}
	r.Action = act
	if act == stack.RuleToTable {
		r.Table = tableToStack(table)
	} else {
		r.Table = table
	}

	if v, ok := tb[linux.FRA_GOTO]; ok {
		if act != stack.RuleGoto {
			return r, false, syserr.ErrInvalidArgument
		}
		r.Goto = u32(v)
		// Backward jumps are prohibited to avoid endless loops.
		if r.Goto <= r.Priority {
			return r, false, syserr.ErrInvalidArgument
		}
	} else if act == stack.RuleGoto {
		return r, false, syserr.ErrInvalidArgument
	}

	r.UIDStart, r.UIDEnd = 0, ^uint32(0)
	if v, ok := tb[linux.FRA_UID_RANGE]; ok {
		start, end := u32(v), u32(v[4:])
		// uid_range_set: both ends must be valid uids, and start <= end.
		if start == ^uint32(0) || end == ^uint32(0) || start > end {
			return r, false, syserr.ErrInvalidArgument
		}
		r.UIDStart, r.UIDEnd = start, end
	}
	return r, userPriority, nil
}

// tableToStack is the stack's name of a table number (main is 0).
func tableToStack(id uint32) uint32 {
	if id == linux.RT_TABLE_MAIN {
		return 0
	}
	return id
}

func prefixLen(p netip.Prefix) uint8 {
	if !p.IsValid() {
		return 0
	}
	return uint8(p.Bits())
}

// compare is ops->compare (fib4_rule_compare, fib6_rule_compare): the
// family-specific part of rule_exists and rule_find.
func compare(r *stack.RouteRule, hdr *linux.RouteMessage, nl *stack.RouteRule) bool {
	if hdr.SrcLen != 0 && prefixLen(r.Src) != hdr.SrcLen {
		return false
	}
	if hdr.DstLen != 0 && prefixLen(r.Dst) != hdr.DstLen {
		return false
	}
	if hdr.TOS != 0 && r.TOS != hdr.TOS {
		return false
	}
	if hdr.SrcLen != 0 && r.Src.Addr() != nl.Src.Addr() {
		return false
	}
	if hdr.DstLen != 0 && r.Dst.Addr() != nl.Dst.Addr() {
		return false
	}
	return true
}

func uidSet(r *stack.RouteRule) bool {
	return r.UIDStart != 0 || r.UIDEnd != ^uint32(0)
}

// ruleExists is rule_exists: every field equal.
func ruleExists(rules []stack.RouteRule, hdr *linux.RouteMessage, nl *stack.RouteRule, table uint32) bool {
	for i := range rules {
		r := &rules[i]
		if r.Action == nl.Action && ruleTableID(r) == table && r.Priority == nl.Priority &&
			r.IIFName == nl.IIFName && r.OIFName == nl.OIFName && r.Mark == nl.Mark && r.MarkMask == nl.MarkMask &&
			r.UIDStart == nl.UIDStart && r.UIDEnd == nl.UIDEnd && r.Protocol == nl.Protocol &&
			compare(r, hdr, nl) {
			return true
		}
	}
	return false
}

// ruleFind is rule_find: the first rule that has every attribute the request
// sets.
func ruleFind(rules []stack.RouteRule, hdr *linux.RouteMessage, nl *stack.RouteRule, table uint32, userPriority bool) int {
	for i := range rules {
		r := &rules[i]
		switch {
		case hdr.Type != 0 && frAction(r.Action) != hdr.Type:
		case table != 0 && ruleTableID(r) != table:
		case userPriority && r.Priority != nl.Priority:
		case nl.IIFName != "" && r.IIFName != nl.IIFName:
		case nl.OIFName != "" && r.OIFName != nl.OIFName:
		case nl.Mark != 0 && r.Mark != nl.Mark:
		case nl.MarkMask != 0 && r.MarkMask != nl.MarkMask:
		case uidSet(nl) && (r.UIDStart != nl.UIDStart || r.UIDEnd != nl.UIDEnd):
		case nl.Protocol != 0 && r.Protocol != nl.Protocol:
		case !compare(r, hdr, nl):
		default:
			return i
		}
	}
	return -1
}

// configure is the part of ops->configure that needs the existing rules and
// routes: the TOS check, and the table for a to_tbl rule that names none
// (IPv4 picks an unused one, IPv6 refuses). usedTables are the tables that
// have routes.
func configure(hdr *linux.RouteMessage, r *stack.RouteRule, rules []stack.RouteRule, usedTables map[uint32]bool, tbGiven bool) *syserr.Error {
	if hdr.Family == linux.AF_INET {
		if hdr.TOS&^linux.IPTOS_TOS_MASK != 0 {
			return syserr.ErrInvalidArgument
		}
	} else if hdr.TOS&3 != 0 {
		// inet_validate_dscp: the ECN bits must be 0.
		return syserr.ErrInvalidArgument
	}
	if r.Action != stack.RuleToTable || tbGiven {
		return nil
	}
	if hdr.Family == linux.AF_INET6 {
		return syserr.ErrInvalidArgument
	}
	// fib_empty_table: the first table id that does not exist.
	exists := func(id uint32) bool {
		if usedTables[id] || id == linux.RT_TABLE_DEFAULT || id == linux.RT_TABLE_MAIN || id == linux.RT_TABLE_LOCAL {
			return true
		}
		return slices.ContainsFunc(rules, func(x stack.RouteRule) bool { return x.Action == stack.RuleToTable && ruleTableID(&x) == id })
	}
	for id := uint32(1); id < 0xffffffff; id++ {
		if !exists(id) {
			r.Table = tableToStack(id)
			return nil
		}
	}
	return syserr.ErrNoBufferSpace
}

// policyStack returns s's stack as a PolicyRouter.
func policyStack(s *netlink.Socket) (inet.PolicyRouter, *syserr.Error) {
	st := s.Stack()
	if st == nil {
		return nil, syserr.ErrProtocolNotSupported
	}
	pr, ok := st.(inet.PolicyRouter)
	if !ok {
		return nil, syserr.ErrNotSupported
	}
	return pr, nil
}

// usedTables are the tables of the stack that hold a route.
func usedTables(pr inet.PolicyRouter) map[uint32]bool {
	used := make(map[uint32]bool)
	for _, rt := range pr.AllRoutes() {
		used[rt.Table] = true
	}
	return used
}

// newRule handles RTM_NEWRULE (fib_nl_newrule).
func (p *Protocol) newRule(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	pr, err := policyStack(s)
	if err != nil {
		return err
	}
	hdr, tb, err := parseRuleMsg(msg)
	if err != nil {
		return err
	}
	table := requestTable(&hdr, tb)
	tbGiven := table != linux.RT_TABLE_UNSPEC
	used := usedTables(pr)
	excl := msg.Header().Flags&linux.NLM_F_EXCL != 0

	var added stack.RouteRule
	err = pr.UpdateRouteRules(hdr.Family, func(rules []stack.RouteRule) ([]stack.RouteRule, *syserr.Error) {
		r, _, err := ruleFromMsg(&hdr, tb, rules, false)
		if err != nil {
			return nil, err
		}
		if excl && ruleExists(rules, &hdr, &r, table) {
			return nil, syserr.ErrExists
		}
		if err := configure(&hdr, &r, rules, used, tbGiven); err != nil {
			return nil, err
		}
		// Behind the last rule whose priority is not above the new one's.
		i := len(rules)
		for i > 0 && rules[i-1].Priority > r.Priority {
			i--
		}
		added = r
		return slices.Insert(rules, i, r), nil
	})
	if err != nil {
		return err
	}
	p.notifyRule(ctx, s, pr, linux.RTM_NEWRULE, hdr.Family, &added, msg)
	return nil
}

// delRule handles RTM_DELRULE (fib_nl_delrule).
func (p *Protocol) delRule(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	pr, err := policyStack(s)
	if err != nil {
		return err
	}
	hdr, tb, err := parseRuleMsg(msg)
	if err != nil {
		return err
	}
	var deleted stack.RouteRule
	err = pr.UpdateRouteRules(hdr.Family, func(rules []stack.RouteRule) ([]stack.RouteRule, *syserr.Error) {
		nl, user, err := ruleFromMsg(&hdr, tb, rules, true)
		if err != nil {
			return nil, err
		}
		i := ruleFind(rules, &hdr, &nl, requestTable(&hdr, tb), user)
		if i < 0 {
			return nil, syserr.ErrNoFileOrDir
		}
		if rules[i].Flags&linux.FIB_RULE_PERMANENT != 0 {
			return nil, syserr.ErrNotPermitted
		}
		deleted = rules[i]
		return slices.Delete(rules, i, i+1), nil
	})
	if err != nil {
		return err
	}
	p.notifyRule(ctx, s, pr, linux.RTM_DELRULE, hdr.Family, &deleted, msg)
	return nil
}

// dumpRules handles the RTM_GETRULE dump (fib_nl_dumprule).
func (p *Protocol) dumpRules(ctx context.Context, s *netlink.Socket, msg *nlmsg.Message, ms *nlmsg.MessageSet) *syserr.Error {
	pr, err := policyStack(s)
	if err != nil {
		return err
	}
	var family primitive.Uint8
	msg.GetData(&family)
	// A dump of all families also lists the multicast-routing rule sets
	// (RTNL_FAMILY_IPMR, RTNL_FAMILY_IP6MR), in this order.
	const familyIPMR, familyIP6MR = 128, 129
	families := []uint8{linux.AF_INET, familyIPMR, familyIP6MR, linux.AF_INET6}
	switch uint8(family) {
	case linux.AF_UNSPEC:
	case linux.AF_INET, linux.AF_INET6:
		families = []uint8{uint8(family)}
	default:
		// Linux answers a dump of a family without rules with an empty one.
		families = nil
	}
	ms.Multi = true
	names := ifaceNames(s.Stack())
	for _, f := range families {
		if f == familyIPMR || f == familyIP6MR {
			// One default rule each (ipmr_rules_init, ip6mr_rules_init): the
			// IPv4 one looks up the IPMR default table, the IPv6 one table main.
			table := uint32(linux.RT_TABLE_DEFAULT)
			if f == familyIP6MR {
				table = linux.RT_TABLE_MAIN
			}
			r := stack.RouteRule{Priority: 0x7fff, Action: stack.RuleToTable, Table: tableToStack(table), UIDEnd: ^uint32(0), Protocol: linux.RTPROT_KERNEL}
			m := ms.AddMessage(linux.NetlinkMessageHeader{Type: linux.RTM_NEWRULE})
			fillRule(m, f, &r, nil, names)
			continue
		}
		rules := pr.RouteRules(f)
		for i := range rules {
			m := ms.AddMessage(linux.NetlinkMessageHeader{Type: linux.RTM_NEWRULE})
			fillRule(m, f, &rules[i], rules, names)
		}
	}
	return nil
}

func ifaceNames(st inet.Stack) map[string]bool {
	names := make(map[string]bool)
	for _, i := range st.Interfaces() {
		names[i.Name] = true
	}
	return names
}

// fillRule is fib_nl_fill_rule plus the family's fill.
func fillRule(m *nlmsg.Message, family uint8, r *stack.RouteRule, rules []stack.RouteRule, ifaces map[string]bool) {
	table := ruleTableID(r)
	flags := r.Flags
	if r.Invert {
		flags |= linux.FIB_RULE_INVERT
	}
	if r.Action == stack.RuleGoto && !slices.ContainsFunc(rules, func(x stack.RouteRule) bool { return x.Priority == r.Goto }) {
		flags |= linux.FIB_RULE_UNRESOLVED
	}
	if r.IIFName != "" && !ifaces[r.IIFName] {
		flags |= linux.FIB_RULE_IIF_DETACHED
	}
	if r.OIFName != "" && !ifaces[r.OIFName] {
		flags |= linux.FIB_RULE_OIF_DETACHED
	}
	hdrTable := uint8(linux.RT_TABLE_COMPAT)
	if table < 256 {
		hdrTable = uint8(table)
	}
	m.Put(&linux.RouteMessage{
		Family: family,
		DstLen: prefixLen(r.Dst),
		SrcLen: prefixLen(r.Src),
		TOS:    r.TOS,
		Table:  hdrTable,
		Type:   frAction(r.Action),
		Flags:  flags,
	})
	m.PutAttr(linux.FRA_TABLE, primitive.AllocateUint32(table))
	m.PutAttr(linux.FRA_SUPPRESS_PREFIXLEN, primitive.AllocateUint32(^uint32(0)))
	proto := r.Protocol
	if proto == 0 && isDefaultRule(family, r) {
		// The rules every namespace starts with are created by the kernel.
		proto = linux.RTPROT_KERNEL
	}
	m.PutAttr(linux.FRA_PROTOCOL, primitive.AllocateUint8(proto))
	if r.IIFName != "" {
		m.PutAttrString(linux.FRA_IIFNAME, r.IIFName)
	}
	if r.OIFName != "" {
		m.PutAttrString(linux.FRA_OIFNAME, r.OIFName)
	}
	if r.Priority != 0 {
		m.PutAttr(linux.FRA_PRIORITY, primitive.AllocateUint32(r.Priority))
	}
	if r.Mark != 0 {
		m.PutAttr(linux.FRA_FWMARK, primitive.AllocateUint32(r.Mark))
	}
	if r.MarkMask != 0 || r.Mark != 0 {
		m.PutAttr(linux.FRA_FWMASK, primitive.AllocateUint32(r.MarkMask))
	}
	if r.Goto != 0 {
		m.PutAttr(linux.FRA_GOTO, primitive.AllocateUint32(r.Goto))
	}
	if uidSet(r) {
		var b [8]byte
		binary.LittleEndian.PutUint32(b[:], r.UIDStart)
		binary.LittleEndian.PutUint32(b[4:], r.UIDEnd)
		m.PutAttr(linux.FRA_UID_RANGE, primitive.AsByteSlice(b[:]))
	}
	if r.Dst.IsValid() {
		m.PutAttr(linux.FRA_DST, primitive.AsByteSlice(r.Dst.Addr().AsSlice()))
	}
	if r.Src.IsValid() {
		m.PutAttr(linux.FRA_SRC, primitive.AsByteSlice(r.Src.Addr().AsSlice()))
	}
}

// isDefaultRule reports whether r is one of the rules a namespace starts
// with. The stack stores them without a protocol so that it can tell when a
// list is the default one.
func isDefaultRule(family uint8, r *stack.RouteRule) bool {
	proto := header.IPv4ProtocolNumber
	if family == linux.AF_INET6 {
		proto = header.IPv6ProtocolNumber
	}
	return slices.Contains(stack.DefaultRouteRules(proto), *r)
}

// notifyRule sends the RTM_NEWRULE or RTM_DELRULE notification to the rule
// multicast group of the family (notify_rule_change).
func (p *Protocol) notifyRule(ctx context.Context, s *netlink.Socket, pr inet.PolicyRouter, typ uint16, family uint8, r *stack.RouteRule, req *nlmsg.Message) {
	group := linux.RTNLGRP_IPV4_RULE
	if family == linux.AF_INET6 {
		group = linux.RTNLGRP_IPV6_RULE
	}
	// The rule set of the dump, for the unresolved goto flag.
	ms := nlmsg.NewMessageSet(s.GetPortID(), req.Header().Seq)
	m := ms.AddMessage(linux.NetlinkMessageHeader{Type: typ})
	fillRule(m, family, r, pr.RouteRules(family), ifaceNames(s.Stack()))
	s.NetworkNamespace().NetlinkMcastTable().Broadcast(ctx, linux.NETLINK_ROUTE, group, m.Finalize())
}
