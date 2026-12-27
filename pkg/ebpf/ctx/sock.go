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

// struct bpf_sock: the context of CGROUP_SOCK and the target of a load
// through a PTR_TO_SOCKET / PTR_TO_SOCK_COMMON pointer (SockAccess). Follows
// net/core/filter.c bpf_sock_is_valid_access, bpf_sock_common_is_valid_access,
// __sock_filter_check_attach_type and sock_filter_is_valid_access at Linux
// a79543c1.
//
// src_ip6 and dst_ip6 have a field per word. dst_port is a 2-byte member
// that a 4-byte load also reads (zero-extended).
const (
	SockBoundDevIf FieldID = iota + 1
	SockFamily
	SockType
	SockProtocol
	SockMark
	SockPriority
	SockSrcIP4
	SockSrcIP6_0
	SockSrcIP6_1
	SockSrcIP6_2
	SockSrcIP6_3
	SockSrcPort
	SockDstPort
	SockDstIP4
	SockDstIP6_0
	SockDstIP6_1
	SockDstIP6_2
	SockDstIP6_3
	SockState
	SockRxQueueMapping
)

const (
	sockSize     = 80
	sockType     = 8
	sockPriority = 20
	sockSrcIP4   = 24
	sockSrcIP6   = 28
	sockSrcPort  = 44
	sockDstPort  = 48
	sockDstIP4   = 52
	sockDstIP6   = 56
	sockState    = 72
)

var sockFields = []Field{
	rw(SockBoundDevIf, "bound_dev_if", 0),
	ro(SockFamily, "family", 4),
	ro(SockType, "type", 8),
	ro(SockProtocol, "protocol", 12),
	rw(SockMark, "mark", 16),
	rw(SockPriority, "priority", 20),
	ro(SockSrcIP4, "src_ip4", 24),
	ro(SockSrcIP6_0, "src_ip6[0]", 28),
	ro(SockSrcIP6_1, "src_ip6[1]", 32),
	ro(SockSrcIP6_2, "src_ip6[2]", 36),
	ro(SockSrcIP6_3, "src_ip6[3]", 40),
	ro(SockSrcPort, "src_port", 44),
	{ID: SockDstPort, Name: "dst_port", Off: 48, Size: 2, Read: true, NarrowRead: true},
	ro(SockDstIP4, "dst_ip4", 52),
	ro(SockDstIP6_0, "dst_ip6[0]", 56),
	ro(SockDstIP6_1, "dst_ip6[1]", 60),
	ro(SockDstIP6_2, "dst_ip6[2]", 64),
	ro(SockDstIP6_3, "dst_ip6[3]", 68),
	ro(SockState, "state", 72),
	ro(SockRxQueueMapping, "rx_queue_mapping", 76),
}

// sockAccess is bpf_sock_is_valid_access (reads and, for the context of
// CGROUP_SOCK, writes: the type is not looked at here).
func sockAccess(off int32, size uint32) (*Field, uint8, bool) {
	if off < 0 || off >= sockSize || size == 0 || uint32(off)%size != 0 {
		return nil, 0, false
	}
	o := uint32(off)
	switch {
	case o == sockState, o == 4, o == sockType, o == 12, o == sockSrcPort, o == 76,
		in(off, sockSrcIP4, sockSrcIP4+4), in(off, sockSrcIP6, sockSrcIP6+16),
		in(off, sockDstIP4, sockDstIP4+4), in(off, sockDstIP6, sockDstIP6+16):
		// Narrow loads inside the member (bpf_ctx_record_field_size 4).
		if !narrowOK(size, 4) {
			return nil, 0, false
		}
		return fieldAt(sockFields, o), uint8(o & 3), true
	case in(off, sockDstPort, sockDstPort+2):
		fieldSize := uint32(2)
		if size == 4 {
			fieldSize = 4
		}
		if !narrowOK(size, fieldSize) {
			return nil, 0, false
		}
		return fieldAt(sockFields, o), uint8(o & (fieldSize - 1)), true
	case in(off, sockDstPort+2, sockDstIP4):
		return nil, 0, false
	}
	if size != 4 {
		return nil, 0, false
	}
	return fieldAt(sockFields, o), 0, true
}

// SockAccess is the verifier's check_sock_access for a load through a socket
// pointer: bpf_sock_common_is_valid_access (common: PTR_TO_SOCK_COMMON) or
// bpf_sock_is_valid_access (PTR_TO_SOCKET). Writes through socket pointers
// are rejected by the verifier before this. The field ids are the Sock*
// ids; the interpreter loads them with SockContext.LoadSock.
func SockAccess(common bool, off int32, size uint32) (f *Field, shift uint8, reason string, ok bool) {
	if common && in(off, sockType, sockPriority+4) {
		return result(off, size, nil, 0, false)
	}
	f, shift, ok = sockAccess(off, size)
	return result(off, size, f, shift, ok)
}

var cgroupSockTable = Table{
	Type: linux.BPF_PROG_TYPE_CGROUP_SOCK, Size: sockSize, Fields: sockFields,
	ValidAccess: sockFilterAccess,
}

// sockFilterAccess is sock_filter_is_valid_access: bpf_sock_is_valid_access,
// then __sock_filter_check_attach_type.
func sockFilterAccess(off int32, size uint32, write bool, attach linux.BPFAttachType) (*Field, uint8, string, bool) {
	f, shift, ok := sockAccess(off, size)
	if !ok {
		return result(off, size, nil, 0, false)
	}
	o := uint32(off)
	switch {
	case o == 0, o == 16, o == sockPriority:
		// bound_dev_if, mark, priority.
		switch attach {
		case linux.BPF_CGROUP_INET_SOCK_CREATE, linux.BPF_CGROUP_INET_SOCK_RELEASE:
			return result(off, size, f, shift, true)
		}
		return result(off, size, nil, 0, false)
	case in(off, sockSrcIP4, sockSrcIP4+4):
		if attach != linux.BPF_CGROUP_INET4_POST_BIND {
			return result(off, size, nil, 0, false)
		}
	case in(off, sockSrcIP6, sockSrcIP6+16):
		if attach != linux.BPF_CGROUP_INET6_POST_BIND {
			return result(off, size, nil, 0, false)
		}
	case in(off, sockSrcPort, sockSrcPort+4):
		if attach != linux.BPF_CGROUP_INET4_POST_BIND && attach != linux.BPF_CGROUP_INET6_POST_BIND {
			return result(off, size, nil, 0, false)
		}
	}
	// read_only:
	return result(off, size, f, shift, !write)
}
