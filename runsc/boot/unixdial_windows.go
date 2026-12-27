// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package boot

import (
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/socket/unix/transport"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/waiter"
)

// DialUnix connects to the stream Unix socket at the absolute path in the root
// container's filesystem, as root, the way connect(2) of a guest process
// would (ADR 0037). The host forwarders use it so the engine's API needs no
// TCP listener that containers could reach.
func (l *Loader) DialUnix(path string) (net.Conn, error) {
	p := fspath.Parse(path)
	if !p.Absolute {
		return nil, fmt.Errorf("guest socket path %q is not absolute", path)
	}
	ctx := l.k.SupervisorContext()
	init := l.k.GlobalInit()
	if init == nil || init.Leader() == nil {
		return nil, fmt.Errorf("the container has no init process")
	}
	root, err := guestRoot(init.Leader().FSContext())
	if err != nil {
		return nil, err
	}
	defer root.DecRef(ctx)
	pop := vfs.PathOperation{Root: root, Start: root, Path: p, FollowFinalSymlink: true}
	creds := auth.NewRootCredentials(l.k.RootUserNamespace())
	bep, err := l.k.VFS().BoundEndpointAt(ctx, creds, &pop, &vfs.BoundEndpointOptions{Addr: path})
	if err != nil {
		return nil, fmt.Errorf("guest socket %s: %w", path, err)
	}
	defer bep.Release(ctx)
	// A full listen backlog is EAGAIN for a non-blocking connect; retry for a short while as a blocking one would wait.
	for deadline := time.Now().Add(5 * time.Second); ; {
		ep := transport.NewConnectioned(ctx, linux.SOCK_STREAM, l.k)
		serr := ep.Connect(ctx, bep)
		if serr == nil {
			return &unixConn{ctx: ctx, ep: ep, path: path, closed: make(chan struct{})}, nil
		}
		ep.Close(ctx)
		if serr != syserr.ErrTryAgain || time.Now().After(deadline) {
			return nil, fmt.Errorf("guest socket %s: %v", path, serr.ToError())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// guestRoot returns a reference on the root directory of fsc. An init process
// that is exiting has an FSContext whose root is already released (at the
// engine's shutdown a forwarder still dials: a path walk from the empty root
// dereferenced nil and took runsc down).
func guestRoot(fsc *kernel.FSContext) (vfs.VirtualDentry, error) {
	if fsc == nil {
		return vfs.VirtualDentry{}, fmt.Errorf("the container's init process has exited")
	}
	root := fsc.RootDirectory()
	if !root.Ok() {
		return vfs.VirtualDentry{}, fmt.Errorf("the container's init process is exiting")
	}
	return root, nil
}

// unixConn is a net.Conn over a connected Sentry Unix stream endpoint. Reads
// and writes block on the endpoint's wait queue; deadlines are not supported.
type unixConn struct {
	ctx       context.Context
	ep        transport.Endpoint
	path      string
	closeOnce sync.Once
	closed    chan struct{} // closed by Close: the endpoint's own close does not wake its waiters
}

// wait blocks until the endpoint reports one of mask (or a hang-up/error).
func (c *unixConn) wait(mask waiter.EventMask) {
	e, ch := waiter.NewChannelEntry(mask | waiter.EventHUp | waiter.EventErr)
	if err := c.ep.EventRegister(&e); err != nil {
		return
	}
	defer c.ep.EventUnregister(&e)
	if c.ep.Readiness(mask|waiter.EventHUp|waiter.EventErr) != 0 {
		return
	}
	select {
	case <-ch:
	case <-c.closed:
	}
}

func (c *unixConn) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

func (c *unixConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	for {
		if c.isClosed() {
			return 0, net.ErrClosed
		}
		out, notify, serr := c.ep.RecvMsg(c.ctx, [][]byte{b}, transport.RecvArgs{})
		if notify != nil {
			notify()
		}
		out.Control.Release(c.ctx)
		switch {
		case serr == nil:
			if out.RecvLen == 0 {
				return 0, io.EOF
			}
			return int(out.RecvLen), nil
		case serr == syserr.ErrWouldBlock:
			c.wait(waiter.ReadableEvents)
		case serr == syserr.ErrClosedForReceive:
			return 0, io.EOF
		default:
			return 0, serr.ToError()
		}
	}
}

func (c *unixConn) Write(b []byte) (int, error) {
	done := 0
	for done < len(b) {
		if c.isClosed() {
			return done, net.ErrClosed
		}
		n, notify, serr := c.ep.SendMsg(c.ctx, [][]byte{b[done:]}, transport.ControlMessages{}, nil)
		if notify != nil {
			notify()
		}
		done += int(n)
		switch {
		case serr == nil:
		case serr == syserr.ErrWouldBlock:
			if n == 0 {
				c.wait(waiter.WritableEvents)
			}
		default:
			return done, serr.ToError()
		}
	}
	return done, nil
}

// CloseWrite passes a half-close on, as the relays expect of a stream.
func (c *unixConn) CloseWrite() error {
	if serr := c.ep.Shutdown(tcpip.ShutdownWrite); serr != nil {
		return serr.ToError()
	}
	return nil
}

func (c *unixConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed); c.ep.Close(c.ctx) })
	return nil
}

type unixAddr string

func (a unixAddr) Network() string { return "unix" }
func (a unixAddr) String() string  { return string(a) }

func (c *unixConn) LocalAddr() net.Addr              { return unixAddr("") }
func (c *unixConn) RemoteAddr() net.Addr             { return unixAddr(c.path) }
func (c *unixConn) SetDeadline(time.Time) error      { return nil }
func (c *unixConn) SetReadDeadline(time.Time) error  { return nil }
func (c *unixConn) SetWriteDeadline(time.Time) error { return nil }
