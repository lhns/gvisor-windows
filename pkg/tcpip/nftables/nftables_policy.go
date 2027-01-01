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

package nftables

// Length caps of the nf_tables attribute policies (net/netfilter/nf_tables_api.c
// nft_table_policy, nft_chain_policy, nft_rule_policy, nft_set_policy,
// nft_expr_policy; lib/nlattr.c:validate_nla) and the error for a dump that
// would need a netlink attribute over 65535 bytes. Names and user data have to
// be capped on input: the dumps echo them, and a netlink attribute length is 16
// bits (ADR 0087, U1).

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip"
)

// exprNameMax is NFT_MODULE_AUTOLOAD_LIMIT, the NFTA_EXPR_NAME limit:
// MODULE_NAME_LEN (56) - sizeof("nft-expr-255-").
const exprNameMax = 42

// AttrMaxStringValidator is AttrMaxLenValidator for NLA_STRING: one trailing
// NUL does not count (lib/nlattr.c:validate_nla).
func AttrMaxStringValidator(maxLen int) NlaPolicyValidator {
	return func(data any) *syserr.AnnotatedError {
		v, ok := data.([]byte)
		if !ok {
			return syserr.NewAnnotatedError(syserr.ErrInvalidArgument, "attribute of invalid type")
		}
		if n := len(v); n > 0 && v[n-1] == 0 {
			v = v[:n-1]
		}
		if len(v) > maxLen {
			return syserr.NewAnnotatedError(syserr.ErrRange, "attribute length too large")
		}
		return nil
	}
}

func nameCap(maxLen int) NlaPolicy {
	return NlaPolicy{nlaType: linux.NLA_STRING, validator: AttrMaxStringValidator(maxLen)}
}

func userDataCap() NlaPolicy {
	return NlaPolicy{nlaType: linux.NLA_BINARY, validator: AttrMaxLenValidator(linux.NFT_USERDATA_MAXLEN)}
}

// The policies list only the attributes with a cap.
var (
	tableMsgPolicy = []NlaPolicy{
		linux.NFTA_TABLE_NAME:     nameCap(linux.NFT_TABLE_MAXNAMELEN - 1),
		linux.NFTA_TABLE_USERDATA: userDataCap(),
	}
	chainMsgPolicy = []NlaPolicy{
		linux.NFTA_CHAIN_TABLE:    nameCap(linux.NFT_TABLE_MAXNAMELEN - 1),
		linux.NFTA_CHAIN_NAME:     nameCap(linux.NFT_CHAIN_MAXNAMELEN - 1),
		linux.NFTA_CHAIN_USERDATA: userDataCap(),
	}
	ruleMsgPolicy = []NlaPolicy{
		linux.NFTA_RULE_TABLE:    nameCap(linux.NFT_TABLE_MAXNAMELEN - 1),
		linux.NFTA_RULE_CHAIN:    nameCap(linux.NFT_CHAIN_MAXNAMELEN - 1),
		linux.NFTA_RULE_USERDATA: userDataCap(),
	}
	setMsgPolicy = []NlaPolicy{
		linux.NFTA_SET_TABLE:    nameCap(linux.NFT_TABLE_MAXNAMELEN - 1),
		linux.NFTA_SET_NAME:     nameCap(linux.NFT_SET_MAXNAMELEN - 1),
		linux.NFTA_SET_USERDATA: userDataCap(),
	}
)

// checkAttrLens applies the validators of the string and binary entries of
// policy to attrs. validateData does not run validators for these types, so
// NfParseWithOpts does not enforce them.
func checkAttrLens(attrs map[uint16]nlmsg.BytesView, policy []NlaPolicy) *syserr.AnnotatedError {
	for typ, data := range attrs {
		if int(typ) >= len(policy) {
			continue
		}
		p := &policy[typ]
		if p.validator == nil || (p.nlaType != linux.NLA_STRING && p.nlaType != linux.NLA_BINARY) {
			continue
		}
		if err := p.validator([]byte(data)); err != nil {
			return err
		}
	}
	return nil
}

// nfParseChecked is NfParseWithOpts with the string and binary length caps of
// the policy enforced.
func nfParseChecked(data nlmsg.AttrsView, policy []NlaPolicy) (map[uint16]nlmsg.BytesView, *syserr.AnnotatedError) {
	attrs, err := NfParseWithOpts(data, &NfParseOpts{Policy: policy})
	if err != nil {
		return nil, err
	}
	if err := checkAttrLens(attrs, policy); err != nil {
		return nil, err
	}
	return attrs, nil
}

// ValidateMsgAttrs applies the length caps of the attribute policy of an
// nf_tables message (names, user data): ERANGE like Linux.
func ValidateMsgAttrs(msgType linux.NfTableMsgType, attrs map[uint16]nlmsg.BytesView) *syserr.AnnotatedError {
	var policy []NlaPolicy
	switch msgType {
	case linux.NFT_MSG_NEWTABLE, linux.NFT_MSG_GETTABLE, linux.NFT_MSG_DELTABLE, linux.NFT_MSG_DESTROYTABLE:
		policy = tableMsgPolicy
	case linux.NFT_MSG_NEWCHAIN, linux.NFT_MSG_GETCHAIN, linux.NFT_MSG_DELCHAIN, linux.NFT_MSG_DESTROYCHAIN:
		policy = chainMsgPolicy
	case linux.NFT_MSG_NEWRULE, linux.NFT_MSG_GETRULE, linux.NFT_MSG_DELRULE, linux.NFT_MSG_DESTROYRULE:
		policy = ruleMsgPolicy
	case linux.NFT_MSG_NEWSET, linux.NFT_MSG_GETSET, linux.NFT_MSG_DELSET, linux.NFT_MSG_DESTROYSET:
		policy = setMsgPolicy
	case linux.NFT_MSG_NEWSETELEM, linux.NFT_MSG_GETSETELEM, linux.NFT_MSG_DELSETELEM, linux.NFT_MSG_DESTROYSETELEM:
		policy = setElemListPolicy
	default:
		return nil
	}
	return checkAttrLens(attrs, policy)
}

// CheckExprName applies the NFTA_EXPR_NAME cap (nft_expr_policy).
func CheckExprName(name string) *syserr.AnnotatedError {
	if len(name) > exprNameMax {
		return syserr.NewAnnotatedError(syserr.ErrRange, "expression name too long")
	}
	return nil
}

// AttrTooLarge is the error of a dump that would need a netlink attribute
// over 65535 bytes: EMSGSIZE like nla_put. The inputs that could make it
// happen are capped, so reaching it is a defect.
func AttrTooLarge(what string) *syserr.AnnotatedError {
	tcpip.Defects.NetlinkAttrTooLarge.Hit("%s", what)
	return syserr.NewAnnotatedError(syserr.ErrMessageTooLong, what+": netlink attribute exceeds 65535 bytes")
}

// linuxExprNames are the nf_tables expressions of Linux, for the errno of a
// set expression that is not stateful (the stateful ones are counter, quota,
// limit, connlimit and last).
var linuxExprNames = map[string]bool{
	"bitwise": true, "byteorder": true, "cmp": true, "ct": true, "dup": true, "dynset": true,
	"exthdr": true, "fib": true, "flow_offload": true, "fwd": true, "hash": true, "immediate": true,
	"inner": true, "log": true, "lookup": true, "masq": true, "match": true, "meta": true, "nat": true,
	"numgen": true, "objref": true, "osf": true, "payload": true, "queue": true, "range": true,
	"redir": true, "reject": true, "rt": true, "socket": true, "synproxy": true, "target": true,
	"tproxy": true, "tunnel": true, "xfrm": true,
}

// validateSetExpr checks an expression of NEWSET (NFTA_SET_EXPR,
// NFTA_SET_EXPRESSIONS) like nft_set_elem_expr_alloc: the type has to exist
// (ENOENT) and be stateful (EOPNOTSUPP). Only counters are evaluated; the
// other stateful ones are kept for the dump, as before.
// Ref: net/netfilter/nf_tables_api.c:nft_set_elem_expr_alloc
func validateSetExpr(info *ExprInfo) *syserr.AnnotatedError {
	if err := CheckExprName(info.ExprName); err != nil {
		return err
	}
	switch info.ExprName {
	case OpTypeCounter.String():
		_, err := initCounter(*info)
		return err
	case "quota", "limit", "connlimit", OpTypeLast.String():
		return nil
	}
	if ToOpType(info.ExprName) != OpTypeUnknown || linuxExprNames[info.ExprName] {
		return syserr.NewAnnotatedError(syserr.ErrNotSupported, "set expression is not stateful: "+info.ExprName)
	}
	return syserr.NewAnnotatedError(syserr.ErrNoFileOrDir, "unknown set expression: "+info.ExprName)
}
