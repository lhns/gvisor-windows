// Copyright 2027 The gVisor Authors.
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

//go:build amd64

package winstub

import (
	"log"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/sentry/profkeys"
)

var probeResyncLogged atomic.Int64

// (probe-m6-resync only) probeResync counts a resyncGS decision (an event per decode:
// the sweep, the chunk join and reseam may decide the same site more than once) and
// logs the first 300 with the bytes around them, to tell code from data.
func probeResync(code []byte, x ins, p int, lost bool) {
	why := "badpfx"
	if lost {
		why = "lost"
	}
	probeResyncWhy(code, x, p, why)
}

// probeResyncWhy is probeResync with the rule named: lost, badpfx, entry (entryAt:
// p is the aligned boundary decoding resumes at).
func probeResyncWhy(code []byte, x ins, p int, why string) {
	if !profkeys.On {
		return
	}
	profkeys.Count("winstub %gs site: resync event, "+why, 0)
	if probeResyncLogged.Add(1) > 300 {
		return
	}
	lo, hi := max(0, x.off-32), min(len(code), p+24)
	log.Printf("winstub: nullcall resync: gsud2 sample resync %s: swallowing insn at -%d (%d bytes), %%gs at 0: % x | % x", why, p-x.off, x.n, code[lo:p], code[p:hi])
}
