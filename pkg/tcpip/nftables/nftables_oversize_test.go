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

// Netlink attributes are limited to 65535 bytes (ADR 0087, U1): dumps must
// split or fail with EMSGSIZE, and the inputs that could make them overflow
// (names, user data, xt info, set expressions) are checked like Linux does.

import (
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/defecttest"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// catchPanic runs f and returns what it panicked with, or nil.
func catchPanic(f func()) (p any) {
	defer func() { p = recover() }()
	f()
	return nil
}

// newBareTable returns an NFTables with one empty inet table.
func newBareTable(tabName string) (*NFTables, *Table) {
	nf := &NFTables{}
	nf.filters[stack.Inet] = &addressFamilyFilter{
		family: stack.Inet,
		tables: make(map[string]*Table),
	}
	tab := &Table{
		name:       tabName,
		sets:       make(map[string]*nftSet),
		setHandles: make(map[uint64]*nftSet),
		afFilter:   nf.filters[stack.Inet],
	}
	nf.filters[stack.Inet].tables[tabName] = tab
	return nf, tab
}

func wantErr(t *testing.T, what string, err *syserr.AnnotatedError, want *syserr.Error) {
	t.Helper()
	if err == nil || err.GetError() != want {
		t.Errorf("%s = %v, want %v", what, err, want)
	}
}

// A1: 4095 four-byte keys are 65520 bytes of NFTA_LIST_ELEM; the catch-all
// element brings the list to 65532, which with the 4-byte header of
// NFTA_SET_ELEM_LIST_ELEMENTS does not fit. Linux splits the dump.
func TestSetElemDumpSplitsBelowAttrLimit(t *testing.T) {
	nf, tab := newBareTable("t")
	set := &nftSet{name: "s", keyLen: 4}
	for i := 0; i < 4095; i++ {
		set.elements = append(set.elements, nftSetElem{startKey: []byte{byte(i >> 8), byte(i), 0, 1}})
	}
	set.catchAllElem = &nftSetElem{}

	ms := &nlmsg.MessageSet{Multi: true}
	var err *syserr.AnnotatedError
	if p := catchPanic(func() { err = nf.fillSetElemListInfo(set, tab, stack.Inet, ms) }); p != nil {
		t.Fatalf("element dump panicked: %v", p)
	}
	if err != nil {
		t.Fatalf("element dump: %v", err)
	}
	if got := len(ms.Messages); got != 2 {
		t.Errorf("dump is %d messages, want 2", got)
	}
	if got := len(parseDumpedElements(t, ms)); got != 4096 {
		t.Errorf("dump has %d elements, want 4096", got)
	}
}

// A4: the NEWSET expression must be a known stateful expression.
func TestNewSetExpressionValidation(t *testing.T) {
	var counter, unknown, notStateful, unknownSecond, longName nlmsg.NestedAttr
	longName.PutAttrString(linux.NFTA_EXPR_NAME, strings.Repeat("a", 300))
	counter.PutAttrString(linux.NFTA_EXPR_NAME, "counter")
	unknown.PutAttrString(linux.NFTA_EXPR_NAME, "nosuchexpr")
	notStateful.PutAttrString(linux.NFTA_EXPR_NAME, "cmp")
	unknownSecond.PutAttr(linux.NFTA_LIST_ELEM, primitive.AsByteSlice(counter))
	unknownSecond.PutAttr(linux.NFTA_LIST_ELEM, primitive.AsByteSlice(unknown))

	for _, tc := range []struct {
		name string
		attr uint16
		expr nlmsg.NestedAttr
		want *syserr.Error // nil: accepted
	}{
		{"counter", linux.NFTA_SET_EXPR, counter, nil},
		{"name over the cap", linux.NFTA_SET_EXPR, longName, syserr.ErrRange},
		{"unknown name", linux.NFTA_SET_EXPR, unknown, syserr.ErrNoFileOrDir},
		{"not stateful", linux.NFTA_SET_EXPR, notStateful, syserr.ErrNotSupported},
		{"unknown in a list", linux.NFTA_SET_EXPRESSIONS, unknownSecond, syserr.ErrNoFileOrDir},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nf, _ := newBareTable("t")
			attrs := map[uint16]nlmsg.BytesView{
				linux.NFTA_SET_TABLE:     nlmsg.BytesView("t"),
				linux.NFTA_SET_NAME:      nlmsg.BytesView("s"),
				linux.NFTA_SET_ID:        nlmsg.BytesView([]byte{0, 0, 0, 1}),
				linux.NFTA_SET_KEY_LEN:   nlmsg.BytesView([]byte{0, 0, 0, 4}),
				linux.NFTA_SET_FLAGS:     nlmsg.BytesView([]byte{0, 0, 0, 8}),
				linux.NFTA_SET_DATA_TYPE: nlmsg.BytesView([]byte{0xff, 0xff, 0xff, 0x00}),
				tc.attr:                  nlmsg.BytesView(tc.expr),
			}
			err := nf.NewSet(attrs, stack.Inet, linux.NLM_F_CREATE, &nlmsg.MessageSet{})
			if tc.want == nil {
				if err != nil {
					t.Errorf("NewSet = %v, want success", err)
				}
				return
			}
			wantErr(t, "NewSet", err, tc.want)
		})
	}
}

// A3: names and user data are capped like the Linux attribute policies
// (NLA_STRING with NFT_*_MAXNAMELEN - 1, NLA_BINARY with NFT_USERDATA_MAXLEN).
func TestValidateMsgAttrsCaps(t *testing.T) {
	name := func(n int) nlmsg.BytesView { return nlmsg.BytesView(strings.Repeat("a", n) + "\x00") }
	data := func(n int) nlmsg.BytesView { return nlmsg.BytesView(make([]byte, n)) }
	const nameMax = linux.NFT_NAME_MAXLEN - 1

	for _, tc := range []struct {
		name    string
		msgType linux.NfTableMsgType
		attr    uint16
		val     nlmsg.BytesView
		want    *syserr.Error // nil: accepted
	}{
		{"table name at the cap", linux.NFT_MSG_NEWTABLE, linux.NFTA_TABLE_NAME, name(nameMax), nil},
		{"table name over the cap", linux.NFT_MSG_NEWTABLE, linux.NFTA_TABLE_NAME, name(nameMax + 1), syserr.ErrRange},
		{"300-byte table name on get", linux.NFT_MSG_GETTABLE, linux.NFTA_TABLE_NAME, name(300), syserr.ErrRange},
		{"table user data at the cap", linux.NFT_MSG_NEWTABLE, linux.NFTA_TABLE_USERDATA, data(linux.NFT_USERDATA_MAXLEN), nil},
		{"table user data over the cap", linux.NFT_MSG_NEWTABLE, linux.NFTA_TABLE_USERDATA, data(linux.NFT_USERDATA_MAXLEN + 1), syserr.ErrRange},
		{"chain name over the cap", linux.NFT_MSG_NEWCHAIN, linux.NFTA_CHAIN_NAME, name(300), syserr.ErrRange},
		{"chain table over the cap", linux.NFT_MSG_NEWCHAIN, linux.NFTA_CHAIN_TABLE, name(300), syserr.ErrRange},
		{"chain user data over the cap", linux.NFT_MSG_NEWCHAIN, linux.NFTA_CHAIN_USERDATA, data(300), syserr.ErrRange},
		{"rule chain over the cap", linux.NFT_MSG_NEWRULE, linux.NFTA_RULE_CHAIN, name(300), syserr.ErrRange},
		{"rule user data over the cap", linux.NFT_MSG_NEWRULE, linux.NFTA_RULE_USERDATA, data(300), syserr.ErrRange},
		{"set name over the cap", linux.NFT_MSG_NEWSET, linux.NFTA_SET_NAME, name(300), syserr.ErrRange},
		{"set user data over the cap", linux.NFT_MSG_NEWSET, linux.NFTA_SET_USERDATA, data(300), syserr.ErrRange},
		{"set name on delete", linux.NFT_MSG_DELSET, linux.NFTA_SET_NAME, name(300), syserr.ErrRange},
		{"other attributes are not checked", linux.NFT_MSG_NEWTABLE, linux.NFTA_TABLE_FLAGS, data(4), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateMsgAttrs(tc.msgType, map[uint16]nlmsg.BytesView{tc.attr: tc.val})
			if tc.want == nil {
				if err != nil {
					t.Errorf("ValidateMsgAttrs = %v, want success", err)
				}
				return
			}
			wantErr(t, "ValidateMsgAttrs", err, tc.want)
		})
	}
}

// A3/A5: set element user data and the names in the element list message are
// capped (nft_set_elem_policy: NFT_USERDATA_MAXLEN; nft_set_elem_list_policy).
func TestNewSetElementsCaps(t *testing.T) {
	verdict, _ := dumpVerdictDataAttr(Verdict{Code: VC(linux.NF_ACCEPT)})
	key, _ := dumpDataAttr([]byte{10, 0, 0, 1})
	elems := func(userData int) nlmsg.NestedAttr {
		var elem nlmsg.NestedAttr
		elem.PutAttr(linux.NFTA_SET_ELEM_KEY, primitive.AsByteSlice(key))
		elem.PutAttr(linux.NFTA_SET_ELEM_DATA, primitive.AsByteSlice(verdict))
		if userData > 0 {
			elem.PutAttr(linux.NFTA_SET_ELEM_USERDATA, primitive.AsByteSlice(make([]byte, userData)))
		}
		var list nlmsg.NestedAttr
		list.PutAttr(linux.NFTA_LIST_ELEM, primitive.AsByteSlice(elem))
		return list
	}
	for _, tc := range []struct {
		name     string
		setName  string
		userData int
		want     *syserr.Error // nil: accepted
	}{
		{"user data at the cap", "s", linux.NFT_USERDATA_MAXLEN, nil},
		{"user data over the cap", "s", linux.NFT_USERDATA_MAXLEN + 1, syserr.ErrRange},
		{"set name over the cap", strings.Repeat("a", 300), 0, syserr.ErrRange},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nf, _ := newBareTable("t")
			newSet := map[uint16]nlmsg.BytesView{
				linux.NFTA_SET_TABLE:     nlmsg.BytesView("t"),
				linux.NFTA_SET_NAME:      nlmsg.BytesView("s"),
				linux.NFTA_SET_ID:        nlmsg.BytesView([]byte{0, 0, 0, 1}),
				linux.NFTA_SET_KEY_LEN:   nlmsg.BytesView([]byte{0, 0, 0, 4}),
				linux.NFTA_SET_FLAGS:     nlmsg.BytesView([]byte{0, 0, 0, 8}),
				linux.NFTA_SET_DATA_TYPE: nlmsg.BytesView([]byte{0xff, 0xff, 0xff, 0x00}),
			}
			if err := nf.NewSet(newSet, stack.Inet, linux.NLM_F_CREATE, &nlmsg.MessageSet{}); err != nil {
				t.Fatalf("NewSet: %v", err)
			}
			var attrs nlmsg.NestedAttr
			attrs.PutAttrString(linux.NFTA_SET_ELEM_LIST_TABLE, "t")
			attrs.PutAttrString(linux.NFTA_SET_ELEM_LIST_SET, tc.setName)
			attrs.PutAttr(linux.NFTA_SET_ELEM_LIST_ELEMENTS, primitive.AsByteSlice(elems(tc.userData)))
			err := nf.NewSetElements(nlmsg.AttrsView(attrs), stack.Inet, 0, &nlmsg.MessageSet{PortID: 100})
			if tc.want == nil {
				if err != nil {
					t.Errorf("NewSetElements = %v, want success", err)
				}
				return
			}
			wantErr(t, "NewSetElements", err, tc.want)
		})
	}
}

func TestLookupSetNameCap(t *testing.T) {
	_, tab := newBareTable("t")
	var attrs nlmsg.NestedAttr
	attrs.PutAttrString(linux.NFTA_LOOKUP_SET, strings.Repeat("a", 300))
	attrs.PutAttr(linux.NFTA_LOOKUP_SREG, nlmsg.PutU32(linux.NFT_REG_1))
	_, err := initLookup(tab, ExprInfo{ExprName: "lookup", ExprData: nlmsg.AttrsView(attrs)})
	wantErr(t, "lookup of a 300-byte set name", err, syserr.ErrRange)
}

// A2: the info of an xt match or target is at least the extension's struct
// and XT_ALIGN of it is XT_ALIGN(sizeof the struct) (nft_match_select_ops,
// xt_check_match, xt_check_target).
func TestXTInfoSize(t *testing.T) {
	nf := newNFTablesStd()
	filter, err := nf.CreateTable(stack.IP, "filter")
	if err != nil {
		t.Fatal(err)
	}
	nat, err := nf.CreateTable(stack.IP, TableNameNAT)
	if err != nil {
		t.Fatal(err)
	}

	var mr linux.NfNATIPV4MultiRangeCompat
	mr.RangeSize = 1
	masq := make([]byte, mr.SizeBytes())
	mr.MarshalBytes(masq)
	var addr linux.XTAddrtypeInfoV1
	var ct linux.XTConntrackMtinfo

	matchAttrs := func(name string, rev uint32, info []byte) ExprInfo {
		var a nlmsg.NestedAttr
		a.PutAttrString(linux.NFTA_MATCH_NAME, name)
		a.PutAttr(linux.NFTA_MATCH_REV, nlmsg.PutU32(rev))
		a.PutAttr(linux.NFTA_MATCH_INFO, primitive.AsByteSlice(info))
		return ExprInfo{ExprName: "match", ExprData: nlmsg.AttrsView(a)}
	}
	targetAttrs := func(name string, rev uint32, info []byte) ExprInfo {
		var a nlmsg.NestedAttr
		a.PutAttrString(linux.NFTA_TARGET_NAME, name)
		a.PutAttr(linux.NFTA_TARGET_REV, nlmsg.PutU32(rev))
		a.PutAttr(linux.NFTA_TARGET_INFO, primitive.AsByteSlice(info))
		return ExprInfo{ExprName: "target", ExprData: nlmsg.AttrsView(a)}
	}
	pad := func(b []byte, n int) []byte { return append(append([]byte(nil), b...), make([]byte, n)...) }

	for _, tc := range []struct {
		name   string
		target bool
		ext    string
		rev    uint32
		info   []byte
		want   bool // accepted
	}{
		// xt_tcp is 12 bytes and xt_udp 10; both align to 16, and the info
		// may not be smaller than the struct.
		{"tcp exact", false, "tcp", 0, make([]byte, linux.SizeOfXTTCP), true},
		{"tcp aligned", false, "tcp", 0, make([]byte, 16), true},
		{"tcp short", false, "tcp", 0, make([]byte, linux.SizeOfXTTCP-1), false},
		{"tcp 17", false, "tcp", 0, make([]byte, 17), false},
		{"tcp 60000", false, "tcp", 0, make([]byte, 60000), false},
		{"udp exact", false, "udp", 0, make([]byte, linux.SizeOfXTUDP), true},
		{"udp short", false, "udp", 0, make([]byte, linux.SizeOfXTUDP-1), false},
		{"udp 60000", false, "udp", 0, make([]byte, 60000), false},
		{"addrtype exact", false, "addrtype", 1, make([]byte, addr.SizeBytes()), true},
		{"addrtype long", false, "addrtype", 1, make([]byte, addr.SizeBytes()+64), false},
		{"conntrack exact", false, "conntrack", 1, make([]byte, ct.SizeBytes()), true},
		{"conntrack long", false, "conntrack", 1, make([]byte, ct.SizeBytes()+64), false},
		{"MASQUERADE exact", true, "MASQUERADE", 0, masq, true},
		{"MASQUERADE long", true, "MASQUERADE", 0, pad(masq, 64), false},
		{"SNAT long", true, "SNAT", 0, pad(masq, 64), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var err *syserr.AnnotatedError
			if tc.target {
				_, err = initTarget(nat, targetAttrs(tc.ext, tc.rev, tc.info))
			} else {
				_, err = initMatch(filter, matchAttrs(tc.ext, tc.rev, tc.info))
			}
			if tc.want && err != nil {
				t.Errorf("got %v, want it accepted", err)
			}
			if !tc.want {
				wantErr(t, "init", err, syserr.ErrInvalidArgument)
			}
		})
	}
}

// The backstop: a dump whose attribute cannot fit the 16-bit length fails with
// EMSGSIZE and counts as a defect, where it used to panic.
func TestDumpAttrTooLarge(t *testing.T) {
	huge := make([]byte, 70000)
	for _, tc := range []struct {
		name string
		dump func() *syserr.AnnotatedError
	}{
		{"set user data", func() *syserr.AnnotatedError {
			nf, tab := newBareTable("t")
			set := &nftSet{name: "s", keyLen: 4, udata: huge}
			return nf.fillSetInfo(set, tab, stack.Inet, &nlmsg.MessageSet{})
		}},
		{"set element user data", func() *syserr.AnnotatedError {
			nf, tab := newBareTable("t")
			set := &nftSet{name: "s", keyLen: 4}
			set.elements = []nftSetElem{{startKey: []byte{1, 2, 3, 4}, userData: huge}}
			return nf.fillSetElemListInfo(set, tab, stack.Inet, &nlmsg.MessageSet{Multi: true})
		}},
		{"set expression", func() *syserr.AnnotatedError {
			nf, tab := newBareTable("t")
			set := &nftSet{name: "s", keyLen: 4, exprInfos: []ExprInfo{{ExprName: "counter", ExprData: huge}}}
			return nf.fillSetInfo(set, tab, stack.Inet, &nlmsg.MessageSet{})
		}},
		{"verdict chain name", func() *syserr.AnnotatedError {
			_, err := dumpVerdictDataAttr(Verdict{Code: VC(linux.NFT_JUMP), Chain: &Chain{name: strings.Repeat("a", 70000)}})
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var err *syserr.AnnotatedError
			var p any
			grew := defecttest.Expect(t, &tcpip.Defects.NetlinkAttrTooLarge, func() {
				p = catchPanic(func() { err = tc.dump() })
			})
			if p != nil {
				t.Fatalf("dump panicked: %v", p)
			}
			wantErr(t, "dump", err, syserr.ErrMessageTooLong)
			if grew != 1 {
				t.Errorf("NetlinkAttrTooLarge grew by %d, want 1", grew)
			}
		})
	}
}

// TestNfParseRunsLengthValidators: NfParseWithOpts applies the length caps of
// string and binary policies, as nla_validate checks .len for NLA_STRING and
// NLA_BINARY (validateData used to skip their validators).
func TestNfParseRunsLengthValidators(t *testing.T) {
	policy := []NlaPolicy{1: nameCap(4), 2: userDataCap()}
	attr := func(typ uint16, n int) nlmsg.AttrsView {
		b := make([]byte, 4+(n+3)&^3)
		b[0], b[1] = byte(4+n), byte((4+n)>>8)
		b[2], b[3] = byte(typ), byte(typ>>8)
		for i := 4; i < 4+n; i++ {
			b[i] = 'a'
		}
		return nlmsg.AttrsView(b)
	}
	for _, tc := range []struct {
		name string
		typ  uint16
		n    int
		want *syserr.Error
	}{
		{"name at the cap", 1, 4, nil},
		{"name over the cap", 1, 5, syserr.ErrRange},
		{"user data at the cap", 2, linux.NFT_USERDATA_MAXLEN, nil},
		{"user data over the cap", 2, linux.NFT_USERDATA_MAXLEN + 1, syserr.ErrRange},
	} {
		_, err := NfParseWithOpts(attr(tc.typ, tc.n), &NfParseOpts{Policy: policy})
		switch {
		case tc.want == nil && err != nil:
			t.Errorf("%s: NfParseWithOpts = %v, want nil", tc.name, err)
		case tc.want != nil && (err == nil || err.GetError() != tc.want):
			t.Errorf("%s: NfParseWithOpts = %v, want %v", tc.name, err, tc.want)
		}
	}
}
