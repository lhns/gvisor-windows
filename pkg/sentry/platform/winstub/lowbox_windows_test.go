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
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
)

// TestStubLowboxProbe: which ways of making an LPAC stub on the reserved
// creation reach the loader breakpoint, how fast, and what the kernel placed in
// the guest range at creation. Log only: one LBPROBE line per combination of
// base token, image and mitigation policy (no named-object directory and no
// grant: neither is needed, results 3v).
func TestStubLowboxProbe(t *testing.T) {
	if !reserveCreate {
		t.Skip("needs the reserved creation")
	}
	dir := t.TempDir()
	sys, _ := windows.GetSystemDirectory()
	n := 0
	for _, base := range []string{"self", "lockdown"} {
		for _, reloc := range []bool{false, true} {
			for _, mit := range []uint64{0, mitForceRelocOff, mitASLROff, mitForceRelocOff | mitASLROff} {
				n++
				img := stubImage()
				if reloc {
					img = relocatableStub(img)
				}
				path := filepath.Join(dir, fmt.Sprintf("lbprobe-%d.exe", n))
				res := lowboxProbeRow(path, img, sys, base, mit, false, false)
				t.Logf("LBPROBE base=%s reloc=%v mit=%#x %s", base, reloc, mit, res)
			}
		}
	}
}

func lowboxProbeRow(path string, img []byte, cwd, base string, mit uint64, mkdir, grant bool) string {
	if err := os.WriteFile(path, img, 0o755); err != nil {
		return "err=write: " + err.Error()
	}
	if grant {
		if err := grantRX(path, mustSid(sidAllRestrictedAppPackages)); err != nil {
			return "err=grant: " + err.Error()
		}
	}
	sb := &sandbox{variant: sbLowbox, lb: lowboxOpts{dir: mkdir}}
	if base == "lockdown" {
		ld := &sandbox{variant: sbLockdown}
		if err := ld.buildLockdown(); err != nil {
			return "err=lockdown: " + err.Error()
		}
		sb.lbBase, sb.lbImpBase = ld.primary, ld.imp
	} else {
		self, err := selfToken()
		if err != nil {
			return "err=" + err.Error()
		}
		sb.lbBase = self
	}
	defer sb.close()
	t0 := qpc()
	l, err := sb.newLowbox()
	if err != nil {
		return "err=tokens: " + err.Error()
	}
	defer l.close()
	tTok := qpc() - t0

	ch := make(chan string, 1)
	go func() {
		runtime.LockOSThread() // the debugger thread; it ends with the goroutine
		optOut := uint32(allAppPackagesOptOut)
		extra := []psAttribute{
			{attribute: psAttrToken, size: unsafe.Sizeof(l.primary), value: uintptr(l.primary)},
			{attribute: psAttrAllAppPackages, size: unsafe.Sizeof(optOut), value: uintptr(unsafe.Pointer(&optOut))},
		}
		if mit != 0 {
			extra = append(extra, psAttribute{attribute: psAttrMitigationOptions, size: unsafe.Sizeof(mit), value: uintptr(unsafe.Pointer(&mit))})
		}
		t1 := qpc()
		pi, err := createStubReserved(path, cwd, extra)
		runtime.KeepAlive(&optOut)
		runtime.KeepAlive(&mit)
		tCreate := qpc() - t1
		if err != nil {
			ch <- fmt.Sprintf("err=%v tokens=%.3fms", err, float64(tTok)/1e6)
			return
		}
		defer pCloseHandle.Call(pi.Process)
		defer pCloseHandle.Call(pi.Thread)
		defer pTerminateProcess.Call(pi.Process, 1)
		var inGuest []rng // what the kernel placed in the guest range, outside its hole
		for _, u := range queryUsed(pi.Process, stubasm.ReserveMin, stubasm.ReserveMax) {
			if u.hi > stubasm.GuestMin && u.lo < stubasm.GuestMax && !(u.lo >= uint64(holeStart) && u.hi <= uint64(holeEnd)) {
				inGuest = append(inGuest, u)
			}
		}
		if l.imp != 0 {
			h := windows.Handle(pi.Thread)
			if err := windows.SetThreadToken(&h, l.imp); err != nil {
				ch <- "err=SetThreadToken: " + err.Error()
				return
			}
		}
		pResumeThread.Call(pi.Thread)
		var ev debugEvent
		dlls := 0
		for {
			if r, _, _ := pWaitDebugEvent.Call(ev.base(), 10000); r == 0 {
				ch <- fmt.Sprintf("err=no debug event in 10 s dlls=%d", dlls)
				return
			}
			switch ev.code() {
			case 1:
				if ev.u32(16) == excBreakpoint {
					ch <- fmt.Sprintf("ok loader-bp tokens=%.3fms create=%.3fms bp=%.3fms dlls=%d in-guest=%v", float64(tTok)/1e6, float64(tCreate)/1e6, float64(qpc()-t1)/1e6, dlls, inGuest)
					return
				}
				pContinueDebug.Call(uintptr(ev.pid()), uintptr(ev.tid()), dbgNotHandled)
				continue
			case 3, 6:
				if h := uintptr(ev.u64(16)); h != 0 {
					pCloseHandle.Call(h)
				}
				if ev.code() == 6 {
					dlls++
				}
			case 5:
				ch <- fmt.Sprintf("err=exited exit=%#x dlls=%d create=%.3fms", ev.u32(16), dlls, float64(tCreate)/1e6)
				return
			}
			pContinueDebug.Call(uintptr(ev.pid()), uintptr(ev.tid()), dbgContinue)
		}
	}()
	return <-ch
}

// TestStubLayout: what the kernel places below ReserveMax when it creates a
// stub, over many creations, low box and lockdown. Log only: one LAYOUT line
// per distinct layout with its count; "bad" marks a layout the start refuses.
func TestStubLayout(t *testing.T) {
	if !reserveCreate {
		t.Skip("needs the reserved creation")
	}
	h := newHarness(t)
	for _, c := range []struct {
		v sandboxVariant
		n int
	}{{sbLowbox, 300}, {sbLockdown, 100}} {
		sb := &sandbox{variant: c.v, mitigations: true, job: true}
		if err := sb.init(h.p.stubPath); err != nil {
			t.Fatalf("%s: %v", c.v, err)
		}
		layouts := map[string]int{}
		for i := 0; i < c.n; i++ {
			ch := make(chan string, 1)
			go func() {
				runtime.LockOSThread() // the debugger thread; it ends with the goroutine
				pi, err := sb.create(h.p.stubPath)
				if err != nil {
					ch <- "error: " + err.Error()
					return
				}
				used := queryUsed(pi.Process, stubasm.ReserveMin, stubasm.ReserveMax)
				pTerminateProcess.Call(pi.Process, 1)
				pCloseHandle.Call(pi.Thread)
				pCloseHandle.Call(pi.Process)
				key := fmt.Sprint(used)
				for _, u := range used {
					if u.hi > stubasm.AreaLo && u.lo < stubasm.GuestMax && !(u.lo >= uint64(holeStart) && u.hi <= uint64(holeEnd)) {
						key = "bad " + key
						break
					}
				}
				ch <- key
			}()
			k := <-ch
			layouts[k]++
		}
		for k, n := range layouts {
			t.Logf("LAYOUT variant=%s count=%d/%d %s", c.v, n, c.n, k)
		}
		sb.close()
	}
}
