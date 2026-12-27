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

// struct bpf_sock_addr, the context of CGROUP_SOCK_ADDR. Follows
// net/core/filter.c sock_addr_is_valid_access at Linux v7.0. The ip6
// arrays have a field per word and Wide fields for the aligned 8-byte
// accesses (user_ip6 at 8 and 16, msg_src_ip6 at 48 only: msg_src_ip6 starts
// at 44, so only one pair is 8-byte aligned).
const (
	SockAddrUserFamily FieldID = iota + 1
	SockAddrUserIP4
	SockAddrUserIP6_0
	SockAddrUserIP6_1
	SockAddrUserIP6_2
	SockAddrUserIP6_3
	SockAddrUserIP6_01
	SockAddrUserIP6_23
	SockAddrUserPort
	SockAddrFamily
	SockAddrType
	SockAddrProtocol
	SockAddrMsgSrcIP4
	SockAddrMsgSrcIP6_0
	SockAddrMsgSrcIP6_1
	SockAddrMsgSrcIP6_2
	SockAddrMsgSrcIP6_3
	SockAddrMsgSrcIP6_12
	SockAddrSk
)

const (
	saSize       = 72
	saUserIP4    = 4
	saUserIP6    = 8
	saUserPort   = 24
	saMsgSrcIP4  = 40
	saMsgSrcIP6  = 44
	saSk         = 64
	saUserFamily = 0
)

var sockAddrFields = []Field{
	ro4(SockAddrUserFamily, "user_family", 0),
	rw(SockAddrUserIP4, "user_ip4", 4),
	rw(SockAddrUserIP6_0, "user_ip6[0]", 8),
	rw(SockAddrUserIP6_1, "user_ip6[1]", 12),
	rw(SockAddrUserIP6_2, "user_ip6[2]", 16),
	rw(SockAddrUserIP6_3, "user_ip6[3]", 20),
	{ID: SockAddrUserIP6_01, Name: "user_ip6[0:2]", Off: 8, Size: 8, Read: true, Write: true, Wide: true},
	{ID: SockAddrUserIP6_23, Name: "user_ip6[2:4]", Off: 16, Size: 8, Read: true, Write: true, Wide: true},
	rw(SockAddrUserPort, "user_port", 24),
	ro4(SockAddrFamily, "family", 28),
	ro4(SockAddrType, "type", 32),
	ro4(SockAddrProtocol, "protocol", 36),
	rw(SockAddrMsgSrcIP4, "msg_src_ip4", 40),
	rw(SockAddrMsgSrcIP6_0, "msg_src_ip6[0]", 44),
	rw(SockAddrMsgSrcIP6_1, "msg_src_ip6[1]", 48),
	rw(SockAddrMsgSrcIP6_2, "msg_src_ip6[2]", 52),
	rw(SockAddrMsgSrcIP6_3, "msg_src_ip6[3]", 56),
	{ID: SockAddrMsgSrcIP6_12, Name: "msg_src_ip6[1:3]", Off: 48, Size: 8, Read: true, Write: true, Wide: true},
	{ID: SockAddrSk, Name: "sk", Off: 64, Size: 8, Read: true, Result: Socket},
}

var cgroupSockAddrTable = Table{
	Type: linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR, Size: saSize, Fields: sockAddrFields,
	ValidAccess: sockAddrAccess,
}

// sockAddrAccess is sock_addr_is_valid_access.
func sockAddrAccess(off int32, size uint32, write bool, attach linux.BPFAttachType) (*Field, uint8, string, bool) {
	fail := func() (*Field, uint8, string, bool) { return result(off, size, nil, 0, false) }
	if off < 0 || off >= saSize || size == 0 || uint32(off)%size != 0 {
		return fail()
	}
	o := uint32(off)

	// Fields that do not belong to the attach type's address family.
	switch {
	case in(off, saUserIP4, saUserIP4+4):
		switch attach {
		case linux.BPF_CGROUP_INET4_BIND, linux.BPF_CGROUP_INET4_CONNECT, linux.BPF_CGROUP_INET4_GETPEERNAME,
			linux.BPF_CGROUP_INET4_GETSOCKNAME, linux.BPF_CGROUP_UDP4_SENDMSG, linux.BPF_CGROUP_UDP4_RECVMSG:
		default:
			return fail()
		}
	case in(off, saUserIP6, saUserIP6+16):
		switch attach {
		case linux.BPF_CGROUP_INET6_BIND, linux.BPF_CGROUP_INET6_CONNECT, linux.BPF_CGROUP_INET6_GETPEERNAME,
			linux.BPF_CGROUP_INET6_GETSOCKNAME, linux.BPF_CGROUP_UDP6_SENDMSG, linux.BPF_CGROUP_UDP6_RECVMSG:
		default:
			return fail()
		}
	case in(off, saMsgSrcIP4, saMsgSrcIP4+4):
		if attach != linux.BPF_CGROUP_UDP4_SENDMSG {
			return fail()
		}
	case in(off, saMsgSrcIP6, saMsgSrcIP6+16):
		if attach != linux.BPF_CGROUP_UDP6_SENDMSG {
			return fail()
		}
	}

	switch {
	case in(off, saUserIP4, saUserIP4+4), in(off, saUserIP6, saUserIP6+16),
		in(off, saMsgSrcIP4, saMsgSrcIP4+4), in(off, saMsgSrcIP6, saMsgSrcIP6+16),
		in(off, saUserPort, saUserPort+4):
		// bpf_ctx_wide_access_ok, for user_ip6 and then msg_src_ip6.
		if size == 8 {
			if o >= saUserIP6 && o+8 <= saUserIP6+16 || o >= saMsgSrcIP6 && o+8 <= saMsgSrcIP6+16 {
				return result(off, size, wideAt(sockAddrFields, o), 0, true)
			}
		}
		if write {
			if size != 4 {
				return fail()
			}
			return result(off, size, fieldAt(sockAddrFields, o), 0, true)
		}
		if !narrowOK(size, 4) {
			return fail()
		}
		return result(off, size, fieldAt(sockAddrFields, o), uint8(o&3), true)
	case in(off, saSk, saSk+8):
		if write || size != 8 {
			return fail()
		}
	case in(off, saUserFamily, 4), in(off, 28, 32), in(off, 32, 36), in(off, 36, 40):
		// user_family, family, type, protocol: 4-byte reads.
		if write || size != 4 {
			return fail()
		}
	default:
		return fail()
	}
	return result(off, size, fieldAt(sockAddrFields, o), 0, true)
}
