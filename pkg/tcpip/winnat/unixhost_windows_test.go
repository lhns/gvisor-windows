// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package winnat

import (
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func listenUnixT(t *testing.T) (net.Listener, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "s.sock")
	l, err := ListenUnix(path)
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	t.Cleanup(func() { l.Close() })
	return l, path
}

// A client's data and half-close reach the server as data and EOF, every time
// (the podman client's stdin EOF was lost about once in ten runs with Go's
// overlapped reads, and a blocking recv missed it too, results 3u); the server's
// answer then reaches the client.
func TestUnixHalfCloseEOF(t *testing.T) {
	l, path := listenUnixT(t)
	n := 2000
	if testing.Short() {
		n = 200
	}
	for i := 0; i < n; i++ {
		got := make(chan error, 1)
		go func() {
			s, err := l.Accept()
			if err != nil {
				got <- err
				return
			}
			defer s.Close()
			b, err := io.ReadAll(s)
			if err == nil && string(b) != "hi\n" {
				err = errors.New("read " + string(b))
			}
			if err == nil {
				_, err = s.Write([]byte("ok"))
			}
			got <- err
		}()
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatalf("iteration %d: dial: %v", i, err)
		}
		if _, err := c.Write([]byte("hi\n")); err != nil {
			t.Fatalf("iteration %d: write: %v", i, err)
		}
		c.(*net.UnixConn).CloseWrite()
		select {
		case err := <-got:
			if err != nil {
				t.Fatalf("iteration %d: server: %v", i, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("iteration %d: the server saw no EOF within 5 s", i)
		}
		c.Close()
	}
}

// Close of a connection ends a read blocked in another goroutine.
func TestUnixCloseUnblocksRead(t *testing.T) {
	l, path := listenUnixT(t)
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := s.Read(make([]byte, 10)); done <- err }()
	time.Sleep(200 * time.Millisecond)
	s.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("read after Close: %v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not end the blocked read")
	}
}

// A client process killed while it sends ends the relay of its connection
// within a few seconds, so relays cannot pile up.
func TestUnixRelayKilledClient(t *testing.T) {
	if p := os.Getenv("WINNAT_UNIX_CLIENT"); p != "" {
		c, err := net.Dial("unix", p)
		if err != nil {
			os.Exit(2)
		}
		buf := make([]byte, 1024)
		for {
			if _, err := c.Write(buf); err != nil {
				os.Exit(3)
			}
			time.Sleep(time.Millisecond)
		}
	}
	l, path := listenUnixT(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestUnixRelayKilledClient$")
	cmd.Env = append(os.Environ(), "WINNAT_UNIX_CLIENT="+path)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	s, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	go io.Copy(io.Discard, b) // the guest side: takes everything, never closes
	relayed := make(chan struct{})
	go func() { Relay(s, a); close(relayed) }()
	time.Sleep(500 * time.Millisecond)
	cmd.Process.Kill()
	cmd.Wait()
	select {
	case <-relayed:
	case <-time.After(5 * time.Second):
		t.Fatal("the relay did not end within 5 s of the client's death")
	}
}

// A read that waits on an idle connection costs little CPU (it polls every recvPoll ms).
func TestUnixIdleReadCPU(t *testing.T) {
	l, path := listenUnixT(t)
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	go s.Read(make([]byte, 10))
	cpu := func() time.Duration {
		var cr, ex, k, u windows.Filetime
		windows.GetProcessTimes(windows.CurrentProcess(), &cr, &ex, &k, &u)
		return time.Duration(k.Nanoseconds() + u.Nanoseconds())
	}
	before := cpu()
	time.Sleep(5 * time.Second)
	used := cpu() - before
	t.Logf("CPU of the process while one read waited 5 s: %v", used)
	if used > 250*time.Millisecond {
		t.Errorf("an idle read used %v of CPU in 5 s", used)
	}
}

// A read that is already waiting when the peer's data arrives returns at once.
func TestUnixWaitingReadLatency(t *testing.T) {
	l, path := listenUnixT(t)
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	go func() { // echo
		b := make([]byte, 64)
		for {
			n, err := s.Read(b)
			if err != nil {
				return
			}
			if _, err := s.Write(b[:n]); err != nil {
				return
			}
		}
	}()
	const rounds = 40
	var worst, sum time.Duration
	b := make([]byte, 1)
	for i := 0; i < rounds; i++ {
		time.Sleep(20 * time.Millisecond) // the echo's read is waiting by now
		t0 := time.Now()
		if _, err := c.Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, b); err != nil {
			t.Fatal(err)
		}
		d := time.Since(t0)
		sum += d
		if d > worst {
			worst = d
		}
	}
	t.Logf("round trip with a waiting read: mean %v, worst %v (%d rounds)", sum/rounds, worst, rounds)
	if mean := sum / rounds; mean > 10*time.Millisecond {
		t.Errorf("a waiting read woke after %v on average, want under 10 ms", mean)
	}
}

// A read that is already waiting when the peer half-closes returns EOF soon.
// Windows AF_UNIX can miss that wake-up (results 3u); the poll then finds the
// EOF only at its next round, and each such end of a request costs that delay.
func TestUnixWaitingReadEOFLatency(t *testing.T) {
	l, path := listenUnixT(t)
	const rounds = 30
	var worst, sum time.Duration
	slow := 0
	for i := 0; i < rounds; i++ {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		s, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan time.Time, 1)
		go func() {
			b := make([]byte, 8)
			for {
				if _, err := s.Read(b); err != nil {
					done <- time.Now()
					return
				}
			}
		}()
		time.Sleep(20 * time.Millisecond) // the read is waiting by now
		t0 := time.Now()
		c.(*net.UnixConn).CloseWrite()
		d := (<-done).Sub(t0)
		sum += d
		if d > worst {
			worst = d
		}
		if d > 20*time.Millisecond {
			slow++
		}
		s.Close()
		c.Close()
	}
	t.Logf("EOF after a waiting read: mean %v, worst %v, %d of %d over 20 ms", sum/rounds, worst, slow, rounds)
	if mean := sum / rounds; mean > 50*time.Millisecond {
		t.Errorf("a waiting read saw the EOF after %v on average, want under 50 ms", mean)
	}
}

// A write is not held up by a read waiting on the same connection in another
// goroutine, as the relay has it: one direction waits for the client's next
// request while the other sends the answer. On a socket without
// WSA_FLAG_OVERLAPPED Windows runs one call at a time, so the answer waited for
// the read's poll round (up to recvPoll), about 1.7 s per `podman run` (results 3za).
func TestUnixWriteWhileReadWaits(t *testing.T) {
	l, path := listenUnixT(t)
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	go s.Read(make([]byte, 8)) // waits: the client sends nothing
	const rounds = 40
	var worst, sum time.Duration
	b := make([]byte, 1)
	for i := 0; i < rounds; i++ {
		time.Sleep(15 * time.Millisecond)
		t0 := time.Now()
		if _, err := s.Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, b); err != nil {
			t.Fatal(err)
		}
		d := time.Since(t0)
		sum += d
		if d > worst {
			worst = d
		}
	}
	t.Logf("write while a read waits: mean %v, worst %v (%d rounds)", sum/rounds, worst, rounds)
	if mean := sum / rounds; mean > 10*time.Millisecond {
		t.Errorf("a write took %v on average while a read waited, want under 10 ms", mean)
	}
}
