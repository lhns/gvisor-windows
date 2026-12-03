// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Microsoft/go-winio"
)

// testPipeUnix: --pipe-forward and --unix-forward to a Unix stream socket of the
// container (ADR 0037). The guest (halfclose) binds /tmp/x.sock ten seconds
// after it starts; a client that connects before that must fail or be closed
// without hanging, and one that connects after must get its echo and EOF, with
// its half-close reaching the guest.
func testPipeUnix() error {
	pipe := fmt.Sprintf("ci-pipeunix-%d", os.Getpid())
	if err := pipeUnixCase("pipeunix-pipe", "--pipe-forward=/tmp/x.sock:"+pipe, func() (net.Conn, error) {
		timeout := 2 * time.Second
		return winio.DialPipe(`\\.\pipe\`+pipe, &timeout)
	}); err != nil {
		return err
	}
	sock := filepath.Join(*workDir, "pipeunix.sock")
	_ = os.Remove(sock)
	return pipeUnixCase("pipeunix-unix", "--unix-forward=/tmp/x.sock:"+sock, func() (net.Conn, error) {
		return net.DialTimeout("unix", sock, 2*time.Second)
	})
}

func pipeUnixCase(name, flag string, dial func() (net.Conn, error)) error {
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	dir := bundle(name, []string{"/bin/halfclose", "/tmp/x.sock", "10"}, false)
	cmd := exec.CommandContext(ctx, *runscExe, runscArgs(name, dir, flag)...)
	var out, errb lockedBuffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()

	// Before the guest binds: the first connection the forwarder accepts is
	// refused or closed, not left hanging.
	var early net.Conn
	var derr error
	for end := time.Now().Add(60 * time.Second); early == nil; time.Sleep(200 * time.Millisecond) {
		var c net.Conn
		if c, derr = dial(); derr == nil {
			early = c
		} else if time.Now().After(end) {
			return fmt.Errorf("%s: the forwarder never accepted (%v); stdout %q stderr %q", name, derr, out.String(), errb.String())
		}
	}
	if strings.Contains(out.String(), "listening") {
		early.Close()
		return fmt.Errorf("%s: the guest listened before the early connection (stdout %q)", name, out.String())
	}
	_, _ = early.Write([]byte("early"))
	early.SetReadDeadline(time.Now().Add(8 * time.Second))
	got, err := io.ReadAll(early)
	early.Close()
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return fmt.Errorf("%s: a connection to a socket nobody listens on hangs (read %q)", name, got)
	}
	if len(got) != 0 {
		return fmt.Errorf("%s: a connection to a socket nobody listens on got %q", name, got)
	}

	// After: the same forwarder serves the next connection.
	for end := time.Now().Add(40 * time.Second); !strings.Contains(out.String(), "listening"); time.Sleep(200 * time.Millisecond) {
		if time.Now().After(end) {
			return fmt.Errorf("%s: the guest never listened; stdout %q stderr %q", name, out.String(), errb.String())
		}
	}
	c, err := dial()
	if err != nil {
		return fmt.Errorf("%s: dialing after the guest listens: %v", name, err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("hi\n")); err != nil {
		return err
	}
	cw, ok := c.(interface{ CloseWrite() error })
	if !ok {
		return fmt.Errorf("%s: the client has no CloseWrite (%T)", name, c)
	}
	if err := cw.CloseWrite(); err != nil {
		return fmt.Errorf("%s: CloseWrite: %v", name, err)
	}
	c.SetReadDeadline(time.Now().Add(20 * time.Second))
	got, err = io.ReadAll(c)
	if want := "eof after 3 bytes: hi\n"; string(got) != want {
		return fmt.Errorf("%s: answer %q, %v, want %q; guest stdout %q stderr %q", name, got, err, want, out.String(), errb.String())
	}
	return nil
}
