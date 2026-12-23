// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package winrunsc

import (
	"net"
	"syscall"
	"testing"
	"time"
)

// fakeListener hands out its results in order, then reports itself closed.
type fakeListener struct {
	results []acceptResult
}

type acceptResult struct {
	c   net.Conn
	err error
}

func (l *fakeListener) Accept() (net.Conn, error) {
	if len(l.results) == 0 {
		return nil, net.ErrClosed
	}
	r := l.results[0]
	l.results = l.results[1:]
	return r.c, r.err
}
func (l *fakeListener) Close() error   { return nil }
func (l *fakeListener) Addr() net.Addr { return &net.UnixAddr{Name: "fake", Net: "unix"} }

// One failed accept (a client that reset before it was accepted) must not end the forward: the API then refused every
// client while the engine ran on (podman-portable node engine-win-api-hang-after-cp).
func TestServeForwardSurvivesTransientAcceptError(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	l := &fakeListener{results: []acceptResult{
		{err: &net.OpError{Op: "accept", Net: "unix", Err: syscall.Errno(10054)}}, // WSAECONNRESET
		{c: a},
	}}
	served := make(chan net.Conn, 1)
	done := make(chan struct{})
	go func() { serveForward("test", l, func(c net.Conn) { served <- c }); close(done) }()
	select {
	case c := <-served:
		if c != a {
			t.Fatalf("served %v, want the connection accepted after the error", c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the connection after a failed accept was never served")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("serveForward did not return once the listener was closed")
	}
}

// A closed listener ends the forward without retrying.
func TestServeForwardStopsWhenClosed(t *testing.T) {
	l := &fakeListener{}
	done := make(chan struct{})
	go func() { serveForward("test", l, func(net.Conn) { t.Error("nothing to serve") }); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("serveForward did not return on a closed listener")
	}
}
