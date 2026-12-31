// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build windows && amd64

package winstub

import (
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

var pGetThreadPriority = k32.NewProc("GetThreadPriority")

// TestDemote: a registered sleep older than the threshold lowers the priority of
// a real thread; unregister restores it; a short sleep is never touched.
func TestDemote(t *testing.T) {
	d := newDemoter(60, demotePrio)
	type res struct{ demoted, restored, short int32 }
	h := make(chan uintptr)
	step := make(chan string)
	out := make(chan res)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		var dup windows.Handle
		cur, _ := windows.GetCurrentProcess()
		if err := windows.DuplicateHandle(cur, windows.CurrentThread(), cur, &dup, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
			t.Errorf("DuplicateHandle: %v", err)
		}
		defer windows.CloseHandle(dup)
		h <- uintptr(dup)
		prio := func() int32 { r, _, _ := pGetThreadPriority.Call(^uintptr(1)); return int32(r) }
		var r res
		for s := range step {
			if s == "done" {
				break
			}
			time.Sleep(250 * time.Millisecond) // (stands for the sleep in wait; the thread must run to be measured, so poll)
			switch s {
			case "demoted":
				r.demoted = prio()
			case "restored":
				r.restored = prio()
			case "short":
				r.short = prio()
			}
			out <- r
		}
	}()
	hd := <-h
	never := func() bool { return false }

	e := d.register(hd, never)
	step <- "demoted"
	if r := <-out; r.demoted != demotePrio {
		t.Errorf("priority after a long sleep = %d, want %d", r.demoted, demotePrio)
	}
	d.unregister(e)
	step <- "restored"
	if r := <-out; r.restored != 0 {
		t.Errorf("priority after unregister = %d, want 0", r.restored)
	}
	// A short sleep: registered and unregistered before the threshold.
	e = d.register(hd, never)
	d.unregister(e)
	step <- "short"
	if r := <-out; r.short != 0 {
		t.Errorf("priority after a short sleep = %d, want 0", r.short)
	}
	step <- "done"

	// The scanner ends with the last entry.
	deadline := time.Now().Add(2 * time.Second)
	for {
		d.mu.Lock()
		run := d.running
		d.mu.Unlock()
		if !run {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("scanner still running with an empty registry")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
