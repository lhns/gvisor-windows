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

// struct bpf_sockopt, the context of CGROUP_SOCKOPT. Follows
// kernel/bpf/cgroup.c cg_sockopt_is_valid_access at Linux v7.0. optval and
// optval_end are PTR_TO_PACKET and PTR_TO_PACKET_END in Linux, so here they
// are Packet and PacketEnd: the context's Packet() is the option buffer and
// Load(SockoptOptvalEnd) is its length.
const (
	SockoptSk FieldID = iota + 1
	SockoptOptval
	SockoptOptvalEnd
	SockoptLevel
	SockoptOptname
	SockoptOptlen
	SockoptRetval
)

const soSize = 40

var sockoptFields = []Field{
	{ID: SockoptSk, Name: "sk", Off: 0, Size: 8, Read: true, Result: Socket},
	{ID: SockoptOptval, Name: "optval", Off: 8, Size: 8, Read: true, Result: Packet},
	{ID: SockoptOptvalEnd, Name: "optval_end", Off: 16, Size: 8, Read: true, Result: PacketEnd},
	{ID: SockoptLevel, Name: "level", Off: 24, Size: 4, Read: true, Write: true},
	{ID: SockoptOptname, Name: "optname", Off: 28, Size: 4, Read: true, Write: true},
	{ID: SockoptOptlen, Name: "optlen", Off: 32, Size: 4, Read: true, Write: true},
	{ID: SockoptRetval, Name: "retval", Off: 36, Size: 4, Read: true, Write: true},
}

var cgroupSockoptTable = Table{
	Type: linux.BPF_PROG_TYPE_CGROUP_SOCKOPT, Size: soSize, Fields: sockoptFields,
	ValidAccess: sockoptAccess,
}

func sockoptAccess(off int32, size uint32, write bool, attach linux.BPFAttachType) (*Field, uint8, string, bool) {
	fail := func() (*Field, uint8, string, bool) { return result(off, size, nil, 0, false) }
	if off < 0 || off >= soSize || size == 0 || uint32(off)%size != 0 {
		return fail()
	}
	o := uint32(off)
	f := fieldAt(sockoptFields, o)
	if write {
		switch o {
		case 36: // retval
			if size != 4 || attach != linux.BPF_CGROUP_GETSOCKOPT {
				return fail()
			}
		case 28, 24: // optname, level
			if size != 4 || attach != linux.BPF_CGROUP_SETSOCKOPT {
				return fail()
			}
		case 32: // optlen
			if size != 4 {
				return fail()
			}
		default:
			return fail()
		}
		return result(off, size, f, 0, true)
	}
	switch {
	case in(off, 0, 24):
		if size != 8 {
			return fail()
		}
	case in(off, 36, 40):
		if size != 4 || attach != linux.BPF_CGROUP_GETSOCKOPT {
			return fail()
		}
	default:
		if size != 4 {
			return fail()
		}
	}
	return result(off, size, f, 0, true)
}
