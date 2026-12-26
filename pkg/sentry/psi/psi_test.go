// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

package psi

import (
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/waiter"
)

func TestStallTotalIsAUnion(t *testing.T) {
	g := &groups[IO] // not used by other tests
	before := g.totalNs[Some]
	now := time.Now()
	Stall(IO, now, now.Add(100*time.Millisecond))
	Stall(IO, now.Add(50*time.Millisecond), now.Add(150*time.Millisecond)) // overlaps
	some, full := Read(IO)
	if got, want := some.TotalUs-before/1000, uint64(150000); got != want {
		t.Errorf("some total = %d us, want %d", got, want)
	}
	if full.TotalUs != 0 {
		t.Errorf("full total = %d us, want 0", full.TotalUs)
	}
}

func TestTriggerFiresOnlyWhenStalled(t *testing.T) {
	var q waiter.Queue
	trig := NewTrigger(Memory, Some, 100*time.Millisecond, time.Second, &q)
	defer trig.Close()

	time.Sleep(300 * time.Millisecond)
	if trig.Pending() {
		t.Fatalf("trigger fired without a stall")
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		now := time.Now()
		Stall(Memory, now, now.Add(100*time.Millisecond))
		time.Sleep(100 * time.Millisecond)
		if trig.Pending() {
			return
		}
	}
	t.Fatalf("trigger did not fire under a stall")
}

func TestTriggerTimerStopsWithTheLastTrigger(t *testing.T) {
	var q waiter.Queue
	trig := NewTrigger(CPU, Some, time.Millisecond, time.Second, &q)
	g := &groups[CPU]
	g.mu.Lock()
	armed := g.timer != nil
	g.mu.Unlock()
	if !armed {
		t.Fatalf("no timer with a trigger")
	}
	trig.Close()
	g.mu.Lock()
	armed = g.timer != nil
	g.mu.Unlock()
	if armed {
		t.Fatalf("timer runs without triggers")
	}
}
