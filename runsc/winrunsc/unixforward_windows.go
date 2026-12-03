// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package winrunsc

import (
	"fmt"
	"net"
	"os"

	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/tcpip/winnat"
	"gvisor.dev/gvisor/runsc/boot"
)

// unixForward serves an AF_UNIX socket file on the Windows host (Windows 10
// 1803 and later) and relays each connection to a TCP port of the sandbox or a Unix socket in the container (ADR 0037). The
// stock podman client cannot dial named pipes (its bindings know unix, tcp and
// ssh only); it can dial this socket. Access is the access to the socket's
// folder: put it in a folder only the current user can enter (ADR 0018).
type unixForward struct {
	target guestTarget
	path   string
}

// parseUnixForward parses GUESTPORT:PATH or /GUEST/SOCKET:PATH (the host path may contain a drive colon).
func parseUnixForward(s string) (*unixForward, error) {
	t, path, ok := cutGuestTarget(s)
	if !ok {
		return nil, fmt.Errorf("invalid --unix-forward %q, want GUESTPORT:PATH or /GUEST/SOCKET:PATH", s)
	}
	return &unixForward{target: t, path: path}, nil
}

func (f *unixForward) start(ld *boot.Loader) error {
	_ = os.Remove(f.path)
	l, err := net.Listen("unix", f.path)
	if err != nil {
		return fmt.Errorf("listening on %s: %w", f.path, err)
	}
	log.Infof("socket %s forwards to %s", f.path, f.target)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if uc, ok := c.(*net.UnixConn); ok {
				c = newWatchConn(uc) // TEMPORARY (unixwatch_windows.go)
			}
			go func() {
				g, err := f.target.dial(ld)
				if err != nil {
					log.Warningf("socket %s: dialing %s: %v", f.path, f.target, err)
					c.Close()
					return
				}
				winnat.Relay(c, g)
			}()
		}
	}()
	return nil
}
