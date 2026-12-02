// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

package winnat

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// noIPv6Resolver is a host resolver like the one of a host without IPv6: A
// queries are answered, AAAA queries fail with SERVFAIL. It speaks DNS over
// an in-memory stream (TCP framing).
func noIPv6Resolver() *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			for {
				var l [2]byte
				if _, err := io.ReadFull(b, l[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := io.ReadFull(b, q); err != nil {
					return
				}
				var p dnsmessage.Parser
				h, err := p.Start(q)
				if err != nil {
					return
				}
				qq, err := p.Question()
				if err != nil {
					return
				}
				rh := dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true}
				if qq.Type != dnsmessage.TypeA {
					rh.RCode = dnsmessage.RCodeServerFailure
				}
				bld := dnsmessage.NewBuilder(nil, rh)
				bld.StartQuestions()
				bld.Question(qq)
				bld.StartAnswers()
				if qq.Type == dnsmessage.TypeA {
					bld.AResource(dnsmessage.ResourceHeader{Name: qq.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30}, dnsmessage.AResource{A: [4]byte{192, 0, 2, 7}})
				}
				r, err := bld.Finish()
				if err != nil {
					return
				}
				binary.BigEndian.PutUint16(l[:], uint16(len(r)))
				if _, err := b.Write(append(l[:], r...)); err != nil {
					return
				}
			}
		}()
		return a, nil
	}}
}

func askDNS(t *testing.T, n *NAT, typ dnsmessage.Type) (dnsmessage.RCode, int) {
	t.Helper()
	name := dnsmessage.MustNewName("registry.example.")
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: name, Type: typ, Class: dnsmessage.ClassINET})
	q, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	resp := n.answerDNS(q)
	if resp == nil {
		t.Fatalf("no answer to %v", typ)
	}
	var m dnsmessage.Message
	if err := m.Unpack(resp); err != nil {
		t.Fatal(err)
	}
	return m.RCode, len(m.Answers)
}

// TestDNSNoIPv6Host: on a host whose resolver cannot answer AAAA (no IPv6),
// the guest gets NOERROR with no AAAA records, not SERVFAIL: musl's resolver
// (alpine) fails the whole name lookup on a SERVFAIL for either family.
func TestDNSNoIPv6Host(t *testing.T) {
	n := &NAT{opts: Options{Resolver: noIPv6Resolver()}}
	if rc, an := askDNS(t, n, dnsmessage.TypeA); rc != dnsmessage.RCodeSuccess || an != 1 {
		t.Errorf("A: rcode %v, %d answers; want success, 1", rc, an)
	}
	if rc, an := askDNS(t, n, dnsmessage.TypeAAAA); rc != dnsmessage.RCodeSuccess || an != 0 {
		t.Errorf("AAAA: rcode %v, %d answers; want success (NODATA), 0", rc, an)
	}
	if rc, an := askDNS(t, n, dnsmessage.TypeMX); rc != dnsmessage.RCodeSuccess || an != 0 {
		t.Errorf("MX: rcode %v, %d answers; want success (NODATA), 0", rc, an)
	}
}
