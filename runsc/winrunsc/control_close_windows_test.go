// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package winrunsc

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
)

// closeWithin must return even if go-winio's listener Close deadlocks (an Accept that lost the close race with an
// error other than nil/ErrFileClosed leaves listenerRoutine waiting for a close that already happened: runsc hung at
// exit, p/mm_madv_remove). Odd iterations race a client connect against the Close.
func TestCloseWithinNeverBlocks(t *testing.T) {
	const n = 2000
	for i := 0; i < n; i++ {
		name := fmt.Sprintf(`\\.\pipe\winrunsc-closetest-%d-%d`, os.Getpid(), i)
		ln, err := winio.ListenPipe(name, nil)
		if err != nil {
			t.Fatalf("iteration %d: ListenPipe: %v", i, err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
		if i%2 == 1 {
			go func() {
				d := 50 * time.Millisecond
				if c, err := winio.DialPipe(name, &d); err == nil {
					c.Close()
				}
			}()
		}
		done := make(chan struct{})
		go func() {
			closeWithin(ln, listenerCloseWait)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("iteration %d of %d: closeWithin blocked for 5 s", i, n)
		}
	}
}
