// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Microsoft/go-winio"
)

// testLchown: chown -h of a dangling symlink on a host-folder bind mount, and
// a tar layer holding a dangling symlink owned by 1000:1000 extracted there,
// as an image unpack does (docs/results/3j-symlink-owner-and-stdin-eof.md).
// Relative links are NTFS symlinks when the user may create them (CI's
// administrator); the link's owner is in its metadata stream.
func testLchown() error {
	dir := filepath.Join(*workDir, "lchown")
	_ = os.RemoveAll(dir)
	must(os.MkdirAll(dir, 0o755))
	extraMounts = []map[string]any{{"destination": "/w", "type": "bind", "source": dir, "options": []string{"rbind", "rw", "case-sensitive", "cache=watched"}}}
	extraCaps = []string{"CAP_CHOWN", "CAP_FOWNER", "CAP_DAC_OVERRIDE"}
	defer func() { extraMounts, extraCaps = nil, nil }()
	script := `cd /w; ln -s missing dl; chown -h 1000:1000 dl && echo chown-ok; echo "dl=$(stat -c %u:%g dl)"; ` +
		`ln -s ../lib/node_modules/x/cli.js deep; chown -h 1000:1000 deep; echo "deep=$(stat -c %u:%g deep)"; ` +
		`mkdir -p /tmp/src/bin; ln -s ../lib/node_modules/h/cli.js /tmp/src/bin/harness; chown -h 1000:1000 /tmp/src/bin/harness /tmp/src/bin; ` +
		`tar -cf /tmp/layer.tar -C /tmp/src . && mkdir x && tar -xpf /tmp/layer.tar -C /w/x && echo untar-ok; ` +
		`echo "tar=$(stat -c %u:%g x/bin/harness) $(readlink x/bin/harness)"; ` +
		`echo "src=$(stat -c %u:%g /tmp/src/bin/harness)"; tar -tvf /tmp/layer.tar; mkdir /tmp/y && tar -xpf /tmp/layer.tar -C /tmp/y; echo "tmpfs=$(stat -c %u:%g /tmp/y/bin/harness)"; exit 0`
	r, err := runsc("lchown", []string{"/bin/sh", "-c", script}, nil)
	if err != nil {
		return err
	}
	if fi, err := os.Lstat(filepath.Join(dir, "dl")); err == nil {
		fmt.Printf("lchown: the dangling link is a native NTFS symlink: %v\n", fi.Mode()&os.ModeSymlink != 0)
	}
	for _, want := range []string{"chown-ok", "dl=1000:1000", "deep=1000:1000", "untar-ok", "tar=1000:1000 ../lib/node_modules/h/cli.js"} {
		if !strings.Contains(r.stdout, want) {
			return fmt.Errorf("%q missing; stdout %q stderr %q", want, r.stdout, r.stderr)
		}
	}
	return nil
}

// testPipeHalfClose: a client of the --pipe-forward named pipe writes, half-closes
// its side and reads the answer the guest sends after its EOF, as a container's
// piped stdin over the Docker attach API does (`echo hi | docker compose run`).
func testPipeHalfClose() error {
	name := fmt.Sprintf("ci-halfclose-%d", os.Getpid())
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	dir := bundle("pipehalfclose", []string{"/bin/halfclose", "8888"}, false)
	cmd := exec.CommandContext(ctx, *runscExe, runscArgs("pipehalfclose", dir, "--network=windows-nat", "--pipe-forward=8888:"+name)...)
	var out, errb lockedBuffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	// Wait for the guest to listen: the forwarder closes a connection it cannot relay.
	for end := time.Now().Add(30 * time.Second); !strings.Contains(out.String(), "listening"); time.Sleep(200 * time.Millisecond) {
		if time.Now().After(end) {
			return fmt.Errorf("the guest never listened; stdout %q stderr %q", out.String(), errb.String())
		}
	}
	timeout := 5 * time.Second
	c, err := winio.DialPipe(`\\.\pipe\`+name, &timeout)
	if err != nil {
		return fmt.Errorf("dialing the pipe: %v", err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("hi\n")); err != nil {
		return err
	}
	cw, ok := c.(interface{ CloseWrite() error })
	if !ok {
		// What docker compose's client does then: nothing, and it waits.
		fmt.Printf("pipehalfclose: the pipe client has no CloseWrite (%T): the pipe is not a message pipe\n", c)
	} else if err := cw.CloseWrite(); err != nil {
		return fmt.Errorf("CloseWrite: %v", err)
	}
	c.SetReadDeadline(time.Now().Add(20 * time.Second))
	got, err := io.ReadAll(c)
	if want := "eof after 3 bytes: hi\n"; string(got) != want {
		return fmt.Errorf("answer %q, %v, want %q (no EOF reached the guest); guest stdout %q", got, err, want, out.String())
	}
	return nil
}

// lockedBuffer is a bytes.Buffer that a child's output goroutine may write
// while the test reads it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
