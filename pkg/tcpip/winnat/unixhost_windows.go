// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package winnat

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ListenUnix serves an AF_UNIX stream socket at path on the Windows host with
// blocking socket calls instead of Go's overlapped I/O. With Go's net package a
// read of an accepted connection sometimes never returned although the socket
// held the peer's EOF (an overlapped MSG_PEEK saw it at once, and a read issued
// again returned it), so a client's half-close (the podman client's stdin EOF)
// and even its exit never reached the guest (results 3u). A blocking receive
// misses that wake-up too; so a read polls the socket every recvPoll ms and
// receives only once it is readable. Reads and writes block on their own
// threads, and Close ends them. The sockets are not inheritable, so no child process (the
// platform's stub processes) keeps a connection open.
func ListenUnix(path string) (net.Listener, error) {
	// WSA_FLAG_OVERLAPPED although every call blocks: on a socket without it
	// Windows runs one call at a time, so a write waited behind the other
	// direction's pending read (results 3za). Accepted sockets inherit it.
	h, err := windows.WSASocket(windows.AF_UNIX, windows.SOCK_STREAM, 0, nil, 0, windows.WSA_FLAG_OVERLAPPED|windows.WSA_FLAG_NO_HANDLE_INHERIT)
	if err != nil {
		return nil, &net.OpError{Op: "socket", Net: "unix", Err: err}
	}
	if err := windows.Bind(h, &windows.SockaddrUnix{Name: path}); err != nil {
		windows.Closesocket(h)
		return nil, &net.OpError{Op: "bind", Net: "unix", Addr: unixAddr(path), Err: err}
	}
	if err := windows.Listen(h, windows.SOMAXCONN); err != nil {
		windows.Closesocket(h)
		return nil, &net.OpError{Op: "listen", Net: "unix", Addr: unixAddr(path), Err: err}
	}
	return &unixListener{h: h, path: path}, nil
}

var (
	ws2         = windows.NewLazySystemDLL("ws2_32.dll")
	procAccept  = ws2.NewProc("accept")
	procWSAPoll = ws2.NewProc("WSAPoll")
)

// wsaPollFd is WSAPOLLFD.
type wsaPollFd struct {
	fd      windows.Handle
	events  int16
	revents int16
}

const pollRdNorm = 0x0100 // POLLRDNORM

// recvPoll is how long a read waits before it asks the socket again: on
// Windows AF_UNIX a receive (overlapped or blocking) that is already waiting
// when the peer's shutdown arrives is sometimes not woken, while a new one
// sees the EOF at once (results 3u).
const recvPoll = 200 // ms

// waitReadable returns once the socket has data, EOF or an error, polling
// every recvPoll ms, or with net.ErrClosed once the conn is closed.
func (c *unixHostConn) waitReadable() error {
	for {
		if c.closed.Load() {
			return net.ErrClosed
		}
		fds := wsaPollFd{fd: c.h, events: pollRdNorm}
		r, _, e := syscall.SyscallN(procWSAPoll.Addr(), uintptr(unsafe.Pointer(&fds)), 1, recvPoll)
		if int32(r) > 0 {
			return nil
		}
		if int32(r) < 0 {
			return c.err("poll", e)
		}
	}
}

type unixListener struct {
	h      windows.Handle
	path   string
	closed atomic.Bool
	once   sync.Once
}

func (l *unixListener) Accept() (net.Conn, error) {
	r, _, e := syscall.SyscallN(procAccept.Addr(), uintptr(l.h), 0, 0)
	if windows.Handle(r) == windows.InvalidHandle {
		if l.closed.Load() {
			return nil, net.ErrClosed
		}
		return nil, &net.OpError{Op: "accept", Net: "unix", Addr: unixAddr(l.path), Err: e}
	}
	h := windows.Handle(r)
	windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, 0)
	return &unixHostConn{h: h, path: l.path}, nil
}

// Close stops the listener; a blocked Accept returns net.ErrClosed. The socket file stays.
func (l *unixListener) Close() error {
	l.once.Do(func() {
		l.closed.Store(true)
		windows.Closesocket(l.h)
	})
	return nil
}

func (l *unixListener) Addr() net.Addr { return unixAddr(l.path) }

type unixAddr string

func (a unixAddr) Network() string { return "unix" }
func (a unixAddr) String() string  { return string(a) }

// unixHostConn is an accepted connection of ListenUnix. Deadlines are not supported.
type unixHostConn struct {
	h      windows.Handle
	path   string
	closed atomic.Bool
	once   sync.Once
}

func (c *unixHostConn) err(op string, err error) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	return &net.OpError{Op: op, Net: "unix", Addr: unixAddr(c.path), Err: err}
}

func (c *unixHostConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if len(b) > 1<<30 {
		b = b[:1<<30]
	}
	if err := c.waitReadable(); err != nil {
		return 0, err
	}
	wb := windows.WSABuf{Len: uint32(len(b)), Buf: &b[0]}
	var n, flags uint32
	if err := windows.WSARecv(c.h, &wb, 1, &n, &flags, nil, nil); err != nil {
		if errors.Is(err, windows.WSAESHUTDOWN) {
			return 0, io.EOF
		}
		return 0, c.err("read", err)
	}
	if n == 0 {
		return 0, io.EOF
	}
	return int(n), nil
}

func (c *unixHostConn) Write(b []byte) (int, error) {
	done := 0
	for done < len(b) {
		if c.closed.Load() {
			return done, net.ErrClosed
		}
		p := b[done:]
		if len(p) > 1<<30 {
			p = p[:1<<30]
		}
		wb := windows.WSABuf{Len: uint32(len(p)), Buf: &p[0]}
		var n uint32
		if err := windows.WSASend(c.h, &wb, 1, &n, 0, nil, nil); err != nil {
			return done, c.err("write", err)
		}
		done += int(n)
	}
	return done, nil
}

// CloseWrite sends the peer EOF, as the relays expect of a stream.
func (c *unixHostConn) CloseWrite() error {
	if err := windows.Shutdown(c.h, windows.SHUT_WR); err != nil {
		return c.err("shutdown", err)
	}
	return nil
}

// Close closes the socket; reads and writes blocked in other threads return net.ErrClosed.
func (c *unixHostConn) Close() error {
	c.once.Do(func() {
		c.closed.Store(true)
		windows.Closesocket(c.h)
	})
	return nil
}

func (c *unixHostConn) LocalAddr() net.Addr              { return unixAddr(c.path) }
func (c *unixHostConn) RemoteAddr() net.Addr             { return unixAddr("") }
func (c *unixHostConn) SetDeadline(time.Time) error      { return nil }
func (c *unixHostConn) SetReadDeadline(time.Time) error  { return nil }
func (c *unixHostConn) SetWriteDeadline(time.Time) error { return nil }
