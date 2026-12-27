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

// struct xdp_md, the context of XDP. Follows net/core/filter.c
// xdp_is_valid_access at Linux v7.0 (no device offload: stores are always
// invalid).
const (
	XdpData FieldID = iota + 1
	XdpDataEnd
	XdpDataMeta
	XdpIngressIfindex
	XdpRxQueueIndex
	XdpEgressIfindex
)

const xdpSize = 24

var xdpFields = []Field{
	{ID: XdpData, Name: "data", Off: 0, Size: 4, Read: true, Result: Packet},
	{ID: XdpDataEnd, Name: "data_end", Off: 4, Size: 4, Read: true, Result: PacketEnd},
	{ID: XdpDataMeta, Name: "data_meta", Off: 8, Size: 4, Read: true, Result: PacketMeta},
	ro4(XdpIngressIfindex, "ingress_ifindex", 12),
	ro4(XdpRxQueueIndex, "rx_queue_index", 16),
	ro4(XdpEgressIfindex, "egress_ifindex", 20),
}

var xdpTable = Table{
	Type: linux.BPF_PROG_TYPE_XDP, Size: xdpSize, Fields: xdpFields,
	ValidAccess: xdpAccess,
}

func xdpAccess(off int32, size uint32, write bool, attach linux.BPFAttachType) (*Field, uint8, string, bool) {
	fail := func() (*Field, uint8, string, bool) { return result(off, size, nil, 0, false) }
	if attach != linux.BPF_XDP_DEVMAP && off == 20 {
		return fail()
	}
	if write || off < 0 || off >= xdpSize || size != 4 || uint32(off)%4 != 0 {
		return fail()
	}
	return result(off, size, fieldAt(xdpFields, uint32(off)), 0, true)
}
