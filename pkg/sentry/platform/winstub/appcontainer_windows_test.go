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
	"runtime"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
)

// TestStubLayout: what the kernel places below ReserveMax when it creates a
// stub, over many creations, AppContainer and lockdown: nothing may be inside
// the guest range outside the hole. One LAYOUT line per distinct layout with
// its count.
func TestStubLayout(t *testing.T) {
	if !reserveCreate {
		t.Skip("needs the reserved creation")
	}
	h := newHarness(t)
	for _, c := range []struct {
		v sandboxVariant
		n int
	}{{sbAppContainer, 100}, {sbLockdown, 50}} {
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
			layouts[<-ch]++
		}
		for k, n := range layouts {
			t.Logf("LAYOUT variant=%s count=%d/%d %s", c.v, n, c.n, k)
			if strings.HasPrefix(k, "bad ") || strings.HasPrefix(k, "error") {
				t.Errorf("variant %s: %d/%d stubs: %s", c.v, n, c.n, k)
			}
		}
		sb.close()
	}
}
