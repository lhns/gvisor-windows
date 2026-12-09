package winnat_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/ethernet"
	"gvisor.dev/gvisor/pkg/tcpip/link/pipe"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/winnat"
)

// behindGuest adds a container to the guest as netavark's bridge does: a stack
// of its own (10.88.0.2) on a link to the guest (10.88.0.1), whose traffic the
// guest forwards and masquerades to eth0's 10.0.2.15.
func behindGuest(t *testing.T, guest *stack.Stack) *stack.Stack {
	t.Helper()
	c := winnat.NewStack(nil)
	t.Cleanup(func() { c.Close() })
	ga, ca := pipe.New("\x02\x00\x00\x00\x00\x01", "\x02\x00\x00\x00\x00\x02", winnat.MTU+header.EthernetMinimumSize)
	subnet := netip.MustParsePrefix("10.88.0.0/24")
	link := func(s *stack.Stack, ep *pipe.Endpoint, ip string) tcpip.NICID {
		id := s.NextNICID()
		if err := s.CreateNICWithOptions(id, ethernet.New(ep), stack.NICOptions{Name: fmt.Sprintf("veth%d", id)}); err != nil {
			t.Fatal(err)
		}
		pa := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: netip.PrefixFrom(netip.MustParseAddr(ip), 24)}
		if err := s.AddProtocolAddress(id, pa, stack.AddressProperties{}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	gNIC := link(guest, ga, "10.88.0.1")
	cNIC := link(c, ca, "10.88.0.2")
	c.SetRouteTable([]tcpip.Route{
		{Destination: subnet, NIC: cNIC},
		{Destination: header.IPv4EmptySubnet, Gateway: netip.MustParseAddr("10.88.0.1"), NIC: cNIC},
	})
	// The first matching route wins, so the bridge's goes before the default route.
	guest.SetRouteTable(append([]tcpip.Route{{Destination: subnet, NIC: gNIC}}, guest.GetRouteTable()...))
	if err := guest.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, true); err != nil {
		t.Fatal(err)
	}
	accept := func() stack.Rule {
		return stack.Rule{Filter: stack.EmptyFilter4(), Target: &stack.AcceptTarget{NetworkProtocol: ipv4.ProtocolNumber}}
	}
	masq := stack.EmptyFilter4()
	masq.Src, masq.SrcMask = netip.MustParseAddr("10.88.0.0"), netip.MustParseAddr("255.255.255.0")
	guest.IPTables().ReplaceTable(stack.NATID, stack.Table{
		Rules: []stack.Rule{
			accept(), accept(), accept(),
			{Filter: masq, Target: &stack.MasqueradeTarget{NetworkProtocol: ipv4.ProtocolNumber}}, accept(),
			{Filter: stack.EmptyFilter4(), Target: &stack.ErrorTarget{NetworkProtocol: ipv4.ProtocolNumber}},
		},
		BuiltinChains: [stack.NumHooks]int{stack.Prerouting: 0, stack.Input: 1, stack.Forward: stack.HookUnset, stack.Output: 2, stack.Postrouting: 3},
		Underflows:    [stack.NumHooks]int{stack.Prerouting: 0, stack.Input: 1, stack.Forward: stack.HookUnset, stack.Output: 2, stack.Postrouting: 4},
	}, false)
	return c
}

// gatewayGet asks GatewayIP:80 from stack s, from source port src (0: any).
func gatewayGet(s *stack.Stack, src uint16) (string, error) {
	client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			ra := fullAddr(winnat.GatewayIP.String(), 80)
			if src != 0 {
				return gonet.DialTCPWithBind(ctx, s, tcpip.FullAddress{Port: src}, ra, ipv4.ProtocolNumber)
			}
			return gonet.DialContextTCP(ctx, s, ra, ipv4.ProtocolNumber)
		},
	}}
	resp, err := client.Get("http://gateway.containers.internal/services/forwarder/all")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

// The gateway's services API answers the guest's own sockets (the engine) and
// resets flows the guest forwards from a container, also when the container uses
// the source port of a guest listener (ADR 0057).
func TestGatewayHTTPGuestOnly(t *testing.T) {
	var hits atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1); io.WriteString(w, "ok") })
	_, s := newGuest(t, winnat.Options{HostLoopback: true, GatewayHTTP: h})
	c := behindGuest(t, s)

	if b, err := gatewayGet(s, 0); err != nil || b != "ok" {
		t.Fatalf("guest socket: got %q, %v", b, err)
	}

	// Control: the container's flows do reach the gateway (here a host listener through HostLoopback).
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		if hc, err := l.Accept(); err == nil {
			io.WriteString(hc, "host\n")
			hc.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cc, err := gonet.DialContextTCP(ctx, c, fullAddr(winnat.GatewayIP.String(), uint16(l.Addr().(*net.TCPAddr).Port)), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("container to the gateway: %v", err)
	}
	line, _ := bufio.NewReader(cc).ReadString('\n')
	cc.Close()
	if line != "host\n" {
		t.Fatalf("container to the gateway: got %q", line)
	}

	if b, err := gatewayGet(c, 0); err == nil {
		t.Fatalf("container reached the gateway API: %q", b)
	}
	const port = 47391
	gl, err := gonet.ListenTCP(s, tcpip.FullAddress{Port: port}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer gl.Close()
	if b, err := gatewayGet(c, port); err == nil {
		t.Fatalf("container with a guest listener's source port reached the gateway API: %q", b)
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("handler ran %d times, want 1 (the guest's request)", n)
	}
}
