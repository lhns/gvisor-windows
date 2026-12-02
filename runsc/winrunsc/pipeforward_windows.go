// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package winrunsc

import (
	"fmt"
	"net"
	"strings"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/tcpip/winnat"
	"gvisor.dev/gvisor/runsc/boot"
)

// pipeForward serves \.\pipe\NAME for the current user only and relays each
// connection to a TCP port of the sandbox or a Unix socket in the container
// (ADR 0018, ADR 0037).
type pipeForward struct {
	target guestTarget
	name   string
}

// parsePipeForward parses GUESTPORT:PIPENAME or /GUEST/SOCKET:PIPENAME.
func parsePipeForward(s string) (*pipeForward, error) {
	t, name, ok := cutGuestTarget(s)
	if !ok || strings.ContainsAny(name, `\/`) {
		return nil, fmt.Errorf("invalid --pipe-forward %q, want GUESTPORT:PIPENAME or /GUEST/SOCKET:PIPENAME", s)
	}
	return &pipeForward{target: t, name: name}, nil
}

// securityDescriptor allows the current user and nobody else: network logons
// are denied explicitly, and the protected DACL has no entry for anyone else
// (so not even the Administrators group, apart from its take-ownership right).
func securityDescriptor() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("D:P(D;;GA;;;NU)(A;;GA;;;%s)", u.User.Sid.String()), nil
}

func (f *pipeForward) start(ld *boot.Loader) error {
	sd, err := securityDescriptor()
	if err != nil {
		return fmt.Errorf("reading the current user: %w", err)
	}
	path := `\\.\pipe\` + f.name
	// A message pipe, as dockerd's: go-winio gives a client CloseWrite (a
	// zero-byte message) only on one, and the relay passes that half-close on
	// to the guest. The Docker client sends a piped stdin's EOF that way
	// (`echo hi | docker compose run ...` hung on a byte pipe, results 3j).
	l, err := winio.ListenPipe(path, &winio.PipeConfig{SecurityDescriptor: sd, MessageMode: true, InputBufferSize: 64 << 10, OutputBufferSize: 64 << 10})
	if err != nil {
		return fmt.Errorf("creating %s: %w", path, err)
	}
	log.Infof("pipe %s (%s) forwards to %s", path, sd, f.target)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				g, err := f.target.dial(ld)
				if err != nil {
					log.Warningf("pipe %s: dialing %s: %v", f.name, f.target, err)
					c.Close()
					return
				}
				winnat.Relay(c, g)
			}()
		}
	}()
	return nil
}

var _ net.Conn
