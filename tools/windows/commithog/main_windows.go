// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

// Command commithog takes the host's commit for the host commit floor's hog test
// (ADR 0074): it commits private memory (VirtualAlloc MEM_COMMIT, never touched)
// in 16 MiB steps until Windows refuses, then in 1 MiB steps.
//
//	-mode once    holds what it got.
//	-mode greedy  keeps trying a 1 MiB commit every 10 ms, so it takes whatever is
//	              freed: another program that takes the commit to the last page.
package main

import (
	"flag"
	"fmt"
	"os"
	"runtime/debug"
	"time"

	"golang.org/x/sys/windows"
)

const mib = 1 << 20

var held uint64

// addrs holds the committed ranges; preallocated, so that committing never needs
// the Go heap to grow (at the limit it could not).
var addrs = make([]uintptr, 0, 1<<16)

// commit commits size more bytes, and returns whether Windows allowed it.
func commit(size uint64) bool {
	a, err := windows.VirtualAlloc(0, uintptr(size), windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		return false
	}
	if len(addrs) < cap(addrs) {
		addrs = append(addrs, a)
	}
	held += size
	return true
}

func main() {
	debug.SetGCPercent(-1) // nothing here is garbage worth collecting
	mode := flag.String("mode", "once", "once or greedy")
	dur := flag.Duration("for", 90*time.Second, "how long to run")
	flag.Parse()
	if *mode != "once" && *mode != "greedy" {
		fmt.Fprintf(os.Stderr, "commithog: unknown mode %q\n", *mode)
		os.Exit(2)
	}
	deadline := time.Now().Add(*dur)
	next := time.Now().Add(5 * time.Second)
	var peak uint64
	tick := func() {
		peak = max(peak, held)
		if time.Now().After(next) {
			next = next.Add(5 * time.Second)
			fmt.Printf("commithog %s: holds %d MB\n", *mode, held/mib)
		}
	}
	step := uint64(16 * mib)
	for time.Now().Before(deadline) {
		if commit(step) {
			tick()
			continue
		}
		if step == mib {
			break
		}
		step = mib
	}
	peak = max(peak, held)
	fmt.Printf("commithog %s: holds %d MB after the first phase, peak %d MB\n", *mode, held/mib, peak/mib)
	for time.Now().Before(deadline) {
		if *mode == "greedy" {
			commit(mib)
		}
		tick()
		time.Sleep(10 * time.Millisecond)
	}
	peak = max(peak, held)
	fmt.Printf("commithog %s: done, peak %d MB\n", *mode, peak/mib)
}
