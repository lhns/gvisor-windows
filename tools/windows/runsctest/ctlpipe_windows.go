// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// testCtlPipe: the control pipe of `runsc run` answers requests of every length
// (docs/results/3e-engine-hang.md). With no pipe buffer, a request of 65 bytes (a
// JSON object of 64 and its newline) hung both sides: the server read the object
// and wrote its answer while the client still waited for the newline to be read.
// memdump requests whose length crosses 64 and 128 bytes, each with a time limit.
func testCtlPipe() error {
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	dir := bundle("ctlpipe", []string{"/bin/busybox", "sleep", "300"}, false)
	cmd := exec.CommandContext(ctx, *runscExe, runscArgs("ctlpipe", dir)...)
	cmd.Env = append(os.Environ(), "RUNSC_MEM_DUMP=1")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()

	memdump := func(prefix string) error {
		c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		r, err := exec.CommandContext(c, *runscExe, "memdump", "ci-ctlpipe", prefix).CombinedOutput()
		if c.Err() != nil {
			return fmt.Errorf("no answer in 30 s")
		}
		if err != nil {
			return fmt.Errorf("%v: %s", err, r)
		}
		return nil
	}
	// The sandbox is up once its control pipe answers.
	base := filepath.Join(*workDir, "ctlpipe")
	must(os.MkdirAll(base, 0o755))
	up := false
	for end := time.Now().Add(60 * time.Second); time.Now().Before(end) && !up; time.Sleep(500 * time.Millisecond) {
		up = memdump(filepath.Join(base, "up")) == nil
	}
	if !up {
		return fmt.Errorf("the control pipe never answered (stderr %q)", errb.String())
	}
	reqLen := func(p string) int {
		b, _ := json.Marshal(struct {
			Op   string `json:"op"`
			Path string `json:"path"`
		}{"memdump", p})
		return len(b) + 1 // json.Encoder adds a newline
	}
	tried := 0
	for k := 0; k < 120; k++ {
		p := filepath.Join(base, "m"+strings.Repeat("x", k))
		n := reqLen(p)
		if n < 62 || (n > 67 && n < 126) || n > 131 {
			continue
		}
		tried++
		if err := memdump(p); err != nil {
			return fmt.Errorf("memdump with a request of %d bytes: %v", n, err)
		}
		fmt.Printf("ctlpipe: request of %d bytes answered\n", n)
	}
	if tried == 0 {
		return fmt.Errorf("no prefix gave a request length near 64 or 128 bytes (work dir %q)", *workDir)
	}
	return nil
}
