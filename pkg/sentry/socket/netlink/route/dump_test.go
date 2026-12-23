// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

package route

import (
	"reflect"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
)

func parsed(t *testing.T, m *nlmsg.Message) *nlmsg.Message {
	t.Helper()
	msg, _, ok := nlmsg.ParseMessage(m.Finalize())
	if !ok {
		t.Fatal("the request does not parse")
	}
	return msg
}

// netavark removes a bridge only when a link dump filtered by IFLA_MASTER (the bridge) comes back empty. The Sentry
// ignored the filter, so every bridge stayed after its last container left, one link, address and route more per
// network, until the dumps passed 4 KiB and Podman's network create failed (node net-network-create-netlink-dump).
func TestLinkDumpMaster(t *testing.T) {
	hdr := linux.NetlinkMessageHeader{Type: linux.RTM_GETLINK, Flags: linux.NLM_F_REQUEST | linux.NLM_F_DUMP}
	m := nlmsg.NewMessage(hdr)
	m.Put(&linux.InterfaceInfoMessage{Family: linux.AF_UNSPEC})
	m.PutAttr(linux.IFLA_MASTER, primitive.AllocateUint32(7))
	if got := linkDumpMaster(parsed(t, m)); got != 7 {
		t.Errorf("master of a dump with IFLA_MASTER 7: %d", got)
	}
	m = nlmsg.NewMessage(hdr)
	m.Put(&linux.InterfaceInfoMessage{Family: linux.AF_UNSPEC})
	if got := linkDumpMaster(parsed(t, m)); got != 0 {
		t.Errorf("master of an unfiltered dump: %d", got)
	}
	m = nlmsg.NewMessage(hdr)
	m.Put(primitive.AllocateUint8(linux.AF_UNSPEC)) // rtgenmsg only, as glibc sends
	if got := linkDumpMaster(parsed(t, m)); got != 0 {
		t.Errorf("master of an rtgenmsg dump: %d", got)
	}
}

func TestDumpedLinksByMaster(t *testing.T) {
	ifaces := map[int32]inet.Interface{1: {Name: "lo"}, 2: {Name: "eth0"}, 3: {Name: "podman1"}, 4: {Name: "veth0", Master: 3}}
	ids := []int32{1, 2, 3, 4}
	if got := dumpedLinks(ids, ifaces, 3); !reflect.DeepEqual(got, []int32{4}) {
		t.Errorf("links with master 3: %v, want [4]", got)
	}
	if got := dumpedLinks(ids, ifaces, 9); len(got) != 0 {
		t.Errorf("links with master 9 (an empty bridge): %v, want none", got)
	}
	if got := dumpedLinks(ids, ifaces, 0); !reflect.DeepEqual(got, ids) {
		t.Errorf("unfiltered: %v, want all", got)
	}
}
