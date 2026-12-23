// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

package netlink

import (
	"bytes"
	"testing"
)

// A dump is split into datagrams of at most responseDatagramSize bytes, as Linux's netlink_dump fills one skb at a time:
// Go's syscall.NetlinkRIB receives with a 4096-byte buffer, and a longer datagram is cut, which fails its parse with
// EINVAL ("route ip+net: netlinkrib: invalid argument" from Podman's network create once an engine had made about 70
// networks; gvisor-windows node net-network-create-netlink-dump).
func TestResponseDatagramsFitAPage(t *testing.T) {
	var bufs [][]byte
	for i := 0; i < 200; i++ {
		bufs = append(bufs, bytes.Repeat([]byte{byte(i)}, 40+i%60)) // messages of 40 to 99 bytes, like RTM_NEWADDR and RTM_NEWLINK
	}
	ds := responseDatagrams(bufs, responseDatagramSize)
	var got [][]byte
	for i, d := range ds {
		n := 0
		for _, b := range d {
			n += len(b)
		}
		if n > responseDatagramSize {
			t.Errorf("datagram %d of %d has %d bytes, more than %d", i, len(ds), n, responseDatagramSize)
		}
		if len(d) == 0 {
			t.Errorf("datagram %d is empty", i)
		}
		got = append(got, d...)
	}
	if len(got) != len(bufs) {
		t.Fatalf("%d messages in the datagrams, want %d", len(got), len(bufs))
	}
	for i := range bufs {
		if !bytes.Equal(got[i], bufs[i]) {
			t.Fatalf("message %d changed or out of order", i)
		}
	}
}

// A message longer than the limit goes alone in a datagram of its own (Linux sizes the skb to fit it).
func TestResponseDatagramsLongMessage(t *testing.T) {
	small, long := make([]byte, 100), make([]byte, responseDatagramSize+500)
	ds := responseDatagrams([][]byte{small, long, small}, responseDatagramSize)
	if len(ds) != 3 || len(ds[1]) != 1 || len(ds[1][0]) != len(long) {
		t.Fatalf("got %d datagrams, want small | long | small", len(ds))
	}
	if responseDatagrams(nil, responseDatagramSize) != nil {
		t.Fatal("no messages must give no datagram")
	}
}
