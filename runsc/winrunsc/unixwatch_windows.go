// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package winrunsc

// TEMPORARY diagnostics for the stdin hang (podman-portable step 8): a read of
// an accepted host AF_UNIX connection that never returns, not even after the
// client died. A read pending for 8 s is probed (what the socket itself holds:
// an overlapped MSG_PEEK) and kicked with a read deadline; the log says whether
// the deadline ended the read, and what the re-issued read returned.

import (
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/log"
)

var watchSeq atomic.Int64

type watchConn struct {
	*net.UnixConn
	id       int64
	mu       sync.Mutex
	pending  time.Time // start of the read in progress, zero when none
	bytes    int64
	kicked   bool // a deadline was set to end the pending read
	reissued bool
	done     chan struct{}
	once     sync.Once
}

func newWatchConn(c *net.UnixConn) *watchConn {
	w := &watchConn{UnixConn: c, id: watchSeq.Add(1), done: make(chan struct{})}
	go w.watch()
	return w
}

func (w *watchConn) Read(b []byte) (int, error) {
	for {
		w.mu.Lock()
		w.pending = time.Now()
		w.mu.Unlock()
		n, err := w.UnixConn.Read(b)
		w.mu.Lock()
		w.pending = time.Time{}
		w.bytes += int64(n)
		kicked, reissued := w.kicked, w.reissued
		w.kicked = false
		w.mu.Unlock()
		if kicked {
			log.Warningf("unixwatch %d: kicked read returned n=%d err=%v (after %d bytes)", w.id, n, err, w.bytes)
			if ne, ok := err.(net.Error); ok && ne.Timeout() && n == 0 {
				w.UnixConn.SetReadDeadline(time.Time{})
				w.mu.Lock()
				w.reissued = true
				w.mu.Unlock()
				continue
			}
		} else if reissued {
			log.Warningf("unixwatch %d: re-issued read returned n=%d err=%v", w.id, n, err)
		}
		return n, err
	}
}

func (w *watchConn) Close() error {
	w.once.Do(func() { close(w.done) })
	return w.UnixConn.Close()
}

func (w *watchConn) watch() {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	probed := false
	for {
		select {
		case <-w.done:
			return
		case <-t.C:
		}
		w.mu.Lock()
		p, b := w.pending, w.bytes
		w.mu.Unlock()
		if probed || p.IsZero() || time.Since(p) < 8*time.Second || b == 0 {
			continue
		}
		probed = true
		log.Warningf("unixwatch %d: read pending %v after %d bytes; socket: %s", w.id, time.Since(p).Round(time.Second), b, w.probe())
		w.mu.Lock()
		w.kicked = true
		w.mu.Unlock()
		w.UnixConn.SetReadDeadline(time.Now())
		go func(start time.Time) {
			time.Sleep(5 * time.Second)
			w.mu.Lock()
			still := w.pending.Equal(start)
			w.mu.Unlock()
			if still {
				log.Warningf("unixwatch %d: read still pending 5 s after its deadline (the cancel did not complete)", w.id)
			}
		}(p)
	}
}

// probe reports what an overlapped MSG_PEEK receive finds on the socket within 200 ms,
// and whether the socket's provider has IFS handles.
func (w *watchConn) probe() string {
	rc, err := w.UnixConn.SyscallConn()
	if err != nil {
		return err.Error()
	}
	var res string
	rc.Control(func(fd uintptr) {
		s := windows.Handle(fd)
		var info windows.WSAProtocolInfo
		size := int32(unsafe.Sizeof(info))
		ifs := "?"
		if windows.Getsockopt(s, windows.SOL_SOCKET, 0x2005 /* SO_PROTOCOL_INFOW */, (*byte)(unsafe.Pointer(&info)), &size) == nil {
			ifs = "no"
			if info.ServiceFlags1&windows.XP1_IFS_HANDLES != 0 {
				ifs = "yes"
			}
		}
		ev, err := windows.CreateEvent(nil, 1, 0, nil)
		if err != nil {
			res = "event: " + err.Error()
			return
		}
		defer windows.CloseHandle(ev)
		var buf [1]byte
		wb := windows.WSABuf{Len: 1, Buf: &buf[0]}
		var ov windows.Overlapped
		ov.HEvent = ev | 1 // no completion packet to the runtime's port
		var n, flags uint32 = 0, windows.MSG_PEEK
		err = windows.WSARecv(s, &wb, 1, &n, &flags, &ov, nil)
		switch {
		case err == nil:
			res = "peek done at once n=" + strconv.Itoa(int(n))
		case err == windows.ERROR_IO_PENDING:
			if e, _ := windows.WaitForSingleObject(ev, 200); e == windows.WAIT_OBJECT_0 {
				werr := windows.WSAGetOverlappedResult(s, &ov, &n, false, &flags)
				res = "peek done in 200 ms n=" + strconv.Itoa(int(n)) + " err=" + errs(werr)
			} else {
				windows.CancelIoEx(s, &ov)
				werr := windows.WSAGetOverlappedResult(s, &ov, &n, true, &flags)
				res = "peek still pending after 200 ms (cancelled: " + errs(werr) + ")"
			}
		default:
			res = "peek error " + err.Error()
		}
		res += ", IFS handles " + ifs
	})
	return res
}

func errs(err error) string {
	if err == nil {
		return "nil"
	}
	return err.Error()
}
