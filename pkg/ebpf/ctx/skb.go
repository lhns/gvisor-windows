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

package ctx

import "gvisor.dev/gvisor/pkg/abi/linux"

// struct __sk_buff, shared by SOCKET_FILTER, SCHED_CLS, SCHED_ACT and
// CGROUP_SKB (one FieldID set; the types differ in what they may touch).
// Follows net/core/filter.c bpf_skb_is_valid_access, sk_filter_is_valid_access,
// cg_skb_is_valid_access, tc_cls_act_is_valid_access at Linux v7.0. The
// __sk_buff.flow_keys member (144) is invalid for these types and has no
// field.
//
// The cb array has a field per word (SkbCB0..4) and two Wide fields for the
// aligned 8-byte accesses (SkbCB01, SkbCB23).
const (
	SkbLen FieldID = iota + 1
	SkbPktType
	SkbMark
	SkbQueueMapping
	SkbProtocol
	SkbVlanPresent
	SkbVlanTCI
	SkbVlanProto
	SkbPriority
	SkbIngressIfindex
	SkbIfindex
	SkbTCIndex
	SkbCB0
	SkbCB1
	SkbCB2
	SkbCB3
	SkbCB4
	SkbCB01
	SkbCB23
	SkbHash
	SkbTCClassid
	SkbData
	SkbDataEnd
	SkbNapiID
	SkbFamily
	SkbRemoteIP4
	SkbLocalIP4
	SkbRemoteIP6_0
	SkbRemoteIP6_1
	SkbRemoteIP6_2
	SkbRemoteIP6_3
	SkbLocalIP6_0
	SkbLocalIP6_1
	SkbLocalIP6_2
	SkbLocalIP6_3
	SkbRemotePort
	SkbLocalPort
	SkbDataMeta
	SkbTstamp
	SkbWireLen
	SkbGSOSegs
	SkbSk
	SkbGSOSize
	SkbTstampType
	SkbHwtstamp
)

// Offsets of __sk_buff members used by the access rules (include/uapi/linux/bpf.h).
const (
	skbSize         = 192
	skbCB           = 48
	skbCBEnd        = 68
	skbTCClassid    = 72
	skbData         = 76
	skbDataEnd      = 80
	skbFamily       = 88
	skbRemoteIP4    = 92
	skbLocalIP4     = 96
	skbRemoteIP6    = 100
	skbLocalIP6     = 116
	skbLocalPortEnd = 140
	skbDataMeta     = 140
	skbFlowKeys     = 144
	skbTstamp       = 152
	skbWireLen      = 160
	skbSk           = 168
	skbTstampType   = 180
	skbHwtstamp     = 184
)

func ro(id FieldID, name string, off uint32) Field {
	return Field{ID: id, Name: name, Off: off, Size: 4, Read: true, NarrowRead: true}
}

func rw(id FieldID, name string, off uint32) Field {
	f := ro(id, name, off)
	f.Write = true
	return f
}

func ro4(id FieldID, name string, off uint32) Field {
	return Field{ID: id, Name: name, Off: off, Size: 4, Read: true}
}

var skbFields = []Field{
	ro(SkbLen, "len", 0),
	ro(SkbPktType, "pkt_type", 4),
	rw(SkbMark, "mark", 8),
	rw(SkbQueueMapping, "queue_mapping", 12),
	ro(SkbProtocol, "protocol", 16),
	ro(SkbVlanPresent, "vlan_present", 20),
	ro(SkbVlanTCI, "vlan_tci", 24),
	ro(SkbVlanProto, "vlan_proto", 28),
	rw(SkbPriority, "priority", 32),
	ro(SkbIngressIfindex, "ingress_ifindex", 36),
	ro(SkbIfindex, "ifindex", 40),
	rw(SkbTCIndex, "tc_index", 44),
	rw(SkbCB0, "cb[0]", 48),
	rw(SkbCB1, "cb[1]", 52),
	rw(SkbCB2, "cb[2]", 56),
	rw(SkbCB3, "cb[3]", 60),
	rw(SkbCB4, "cb[4]", 64),
	{ID: SkbCB01, Name: "cb[0:2]", Off: 48, Size: 8, Read: true, Write: true, Wide: true},
	{ID: SkbCB23, Name: "cb[2:4]", Off: 56, Size: 8, Read: true, Write: true, Wide: true},
	ro(SkbHash, "hash", 68),
	rw(SkbTCClassid, "tc_classid", 72),
	{ID: SkbData, Name: "data", Off: 76, Size: 4, Read: true, Result: Packet},
	{ID: SkbDataEnd, Name: "data_end", Off: 80, Size: 4, Read: true, Result: PacketEnd},
	ro(SkbNapiID, "napi_id", 84),
	ro(SkbFamily, "family", 88),
	ro4(SkbRemoteIP4, "remote_ip4", 92),
	ro4(SkbLocalIP4, "local_ip4", 96),
	ro4(SkbRemoteIP6_0, "remote_ip6[0]", 100),
	ro4(SkbRemoteIP6_1, "remote_ip6[1]", 104),
	ro4(SkbRemoteIP6_2, "remote_ip6[2]", 108),
	ro4(SkbRemoteIP6_3, "remote_ip6[3]", 112),
	ro4(SkbLocalIP6_0, "local_ip6[0]", 116),
	ro4(SkbLocalIP6_1, "local_ip6[1]", 120),
	ro4(SkbLocalIP6_2, "local_ip6[2]", 124),
	ro4(SkbLocalIP6_3, "local_ip6[3]", 128),
	ro(SkbRemotePort, "remote_port", 132),
	ro(SkbLocalPort, "local_port", 136),
	{ID: SkbDataMeta, Name: "data_meta", Off: 140, Size: 4, Read: true, Result: PacketMeta},
	{ID: SkbTstamp, Name: "tstamp", Off: 152, Size: 8, Read: true, Write: true},
	ro(SkbWireLen, "wire_len", 160),
	ro(SkbGSOSegs, "gso_segs", 164),
	{ID: SkbSk, Name: "sk", Off: 168, Size: 8, Read: true, Result: SockCommon, MaybeNull: true},
	ro(SkbGSOSize, "gso_size", 176),
	{ID: SkbTstampType, Name: "tstamp_type", Off: 180, Size: 1, Read: true},
	{ID: SkbHwtstamp, Name: "hwtstamp", Off: 184, Size: 8, Read: true},
}

// skbAccess is bpf_skb_is_valid_access. It checks the access and picks the
// field; it does not apply the per-type rules.
func skbAccess(off int32, size uint32, write bool) (*Field, uint8, bool) {
	if off < 0 || off >= skbSize || size == 0 || uint32(off)%size != 0 {
		return nil, 0, false
	}
	o := uint32(off)
	switch {
	case in(off, skbCB, skbCBEnd):
		// Any size, as long as it ends inside cb.
		if o+size > skbCBEnd {
			return nil, 0, false
		}
		if size == 8 {
			return wideAt(skbFields, o), 0, true
		}
		return fieldAt(skbFields, o), uint8(o & 3), true
	case in(off, skbData, skbData+4), in(off, skbDataEnd, skbDataEnd+4), in(off, skbDataMeta, skbDataMeta+4):
		if size != 4 {
			return nil, 0, false
		}
	case in(off, skbRemoteIP6, skbRemoteIP6+16), in(off, skbLocalIP6, skbLocalIP6+16),
		in(off, skbRemoteIP4, skbRemoteIP4+4), in(off, skbLocalIP4, skbLocalIP4+4):
		if size != 4 {
			return nil, 0, false
		}
	case in(off, skbFlowKeys, skbFlowKeys+8):
		return nil, 0, false
	case in(off, skbHwtstamp, skbHwtstamp+8):
		if write || size != 8 {
			return nil, 0, false
		}
	case in(off, skbTstamp, skbTstamp+8):
		if size != 8 {
			return nil, 0, false
		}
	case in(off, skbSk, skbSk+8):
		if write || size != 8 {
			return nil, 0, false
		}
	case o == skbTstampType:
		return nil, 0, false
	case in(off, skbTstampType+1, skbHwtstamp):
		// Padding.
		return nil, 0, false
	default:
		if write {
			if size != 4 {
				return nil, 0, false
			}
		} else if !narrowOK(size, 4) {
			return nil, 0, false
		}
		return fieldAt(skbFields, o), uint8(o & 3), true
	}
	return fieldAt(skbFields, o), 0, true
}

var socketFilterTable = Table{
	Type: linux.BPF_PROG_TYPE_SOCKET_FILTER, Size: skbSize, Fields: skbFields,
	ValidAccess: skFilterAccess,
}

// skFilterAccess is sk_filter_is_valid_access.
func skFilterAccess(off int32, size uint32, write bool, _ linux.BPFAttachType) (*Field, uint8, string, bool) {
	switch {
	case in(off, skbTCClassid, skbTCClassid+4),
		in(off, skbData, skbData+4), in(off, skbDataMeta, skbDataMeta+4), in(off, skbDataEnd, skbDataEnd+4),
		in(off, skbFamily, skbLocalPortEnd),
		in(off, skbTstamp, skbTstamp+8), in(off, skbWireLen, skbWireLen+4),
		in(off, skbHwtstamp, skbHwtstamp+8):
		return result(off, size, nil, 0, false)
	}
	if write && !in(off, skbCB, skbCBEnd) {
		return result(off, size, nil, 0, false)
	}
	f, shift, ok := skbAccess(off, size, write)
	return result(off, size, f, shift, ok)
}

var cgroupSkbTable = Table{
	Type: linux.BPF_PROG_TYPE_CGROUP_SKB, Size: skbSize, Fields: skbFields,
	ValidAccess: cgSkbAccess,
}

// cgSkbAccess is cg_skb_is_valid_access. Loads are privileged only, so the
// CAP_BPF checks (data, data_end, tstamp writes) always pass.
func cgSkbAccess(off int32, size uint32, write bool, _ linux.BPFAttachType) (*Field, uint8, string, bool) {
	switch {
	case in(off, skbTCClassid, skbTCClassid+4), in(off, skbDataMeta, skbDataMeta+4), in(off, skbWireLen, skbWireLen+4):
		return result(off, size, nil, 0, false)
	}
	if write {
		switch {
		case in(off, 8, 12), in(off, 32, 36), in(off, skbCB, skbCBEnd), in(off, skbTstamp, skbTstamp+8):
		default:
			return result(off, size, nil, 0, false)
		}
	}
	f, shift, ok := skbAccess(off, size, write)
	return result(off, size, f, shift, ok)
}

var schedClsTable = Table{
	Type: linux.BPF_PROG_TYPE_SCHED_CLS, Size: skbSize, Fields: skbFields,
	ValidAccess: tcAccess,
}

var schedActTable = Table{
	Type: linux.BPF_PROG_TYPE_SCHED_ACT, Size: skbSize, Fields: skbFields,
	ValidAccess: tcAccess,
}

// tcAccess is tc_cls_act_is_valid_access.
func tcAccess(off int32, size uint32, write bool, _ linux.BPFAttachType) (*Field, uint8, string, bool) {
	if write {
		switch {
		case in(off, 8, 12), in(off, 44, 48), in(off, 32, 36), in(off, skbTCClassid, skbTCClassid+4),
			in(off, skbCB, skbCBEnd), in(off, skbTstamp, skbTstamp+8), in(off, 12, 16):
		default:
			return result(off, size, nil, 0, false)
		}
	}
	switch {
	case in(off, skbFamily, skbLocalPortEnd):
		return result(off, size, nil, 0, false)
	case off == skbTstampType:
		// Not through bpf_skb_is_valid_access: a byte, whole-field access.
		if size != 1 {
			return result(off, size, nil, 0, false)
		}
		return result(off, size, fieldAt(skbFields, skbTstampType), 0, true)
	}
	f, shift, ok := skbAccess(off, size, write)
	return result(off, size, f, shift, ok)
}
