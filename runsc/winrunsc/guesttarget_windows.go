// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package winrunsc

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"gvisor.dev/gvisor/runsc/boot"
)

// guestTarget is where a host forwarder relays a connection: a TCP port of the
// sandbox (through the NAT gateway) or, when it starts with "/", a Unix stream
// socket in the container's filesystem (ADR 0037). A Unix target leaves no
// TCP listener in the sandbox that containers could reach.
type guestTarget struct {
	port uint16
	path string
}

// cutGuestTarget splits "TARGET:REST" at the first colon; TARGET is a port or an
// absolute guest path (guest paths cannot hold the colon here).
func cutGuestTarget(s string) (guestTarget, string, bool) {
	t, rest, ok := strings.Cut(s, ":")
	if !ok || rest == "" {
		return guestTarget{}, "", false
	}
	if strings.HasPrefix(t, "/") {
		return guestTarget{path: t}, rest, true
	}
	port, err := strconv.ParseUint(t, 10, 16)
	if err != nil || port == 0 {
		return guestTarget{}, "", false
	}
	return guestTarget{port: uint16(port)}, rest, true
}

func (g guestTarget) String() string {
	if g.path != "" {
		return "guest socket " + g.path
	}
	return fmt.Sprintf("guest port %d", g.port)
}

// needsNAT reports whether the target is reached through --network=windows-nat.
func (g guestTarget) needsNAT() bool { return g.path == "" }

func (g guestTarget) dial(l *boot.Loader) (net.Conn, error) {
	if g.path != "" {
		return l.DialUnix(g.path)
	}
	nat := boot.WindowsNAT
	if nat == nil {
		return nil, fmt.Errorf("no windows-nat network")
	}
	return nat.DialGuest(g.port)
}
