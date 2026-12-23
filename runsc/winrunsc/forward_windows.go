// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package winrunsc

import (
	"errors"
	stdlog "log"
	"net"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/winnat"
	"gvisor.dev/gvisor/runsc/boot"
)

// serveForward accepts connections on l and hands each to serve in a goroutine of its own, until l is closed. A failed
// accept (on Windows a client that reset before it was accepted fails the accept with WSAECONNRESET) is written to
// stderr, which is the engine's log, and retried after a pause: the loop used to end on the first error, and the API
// then refused every client while the engine ran on (podman-portable node engine-win-api-hang-after-cp).
func serveForward(name string, l net.Listener, serve func(net.Conn)) {
	const maxPause = time.Second
	pause := 5 * time.Millisecond
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			stdlog.Printf("runsc: %s: accept failed, retrying in %v: %v", name, pause, err)
			time.Sleep(pause)
			pause = min(2*pause, maxPause)
			continue
		}
		pause = 5 * time.Millisecond
		go serve(c)
	}
}

// relayToGuest relays c to the forward's target; a failed dial closes c and is written to stderr (the engine's log): the
// client sees only an EOF.
func relayToGuest(name string, t guestTarget, ld *boot.Loader) func(net.Conn) {
	return func(c net.Conn) {
		g, err := t.dial(ld)
		if err != nil {
			stdlog.Printf("runsc: %s: dialing %s: %v", name, t, err)
			c.Close()
			return
		}
		winnat.Relay(c, g)
	}
}
