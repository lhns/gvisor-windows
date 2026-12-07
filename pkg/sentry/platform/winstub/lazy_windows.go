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

	"gvisor.dev/gvisor/pkg/hostarch"

	"gvisor.dev/gvisor/pkg/sentry/profkeys"
)

// Lazy patching of anonymous code (ADR 0047). Memory the guest made executable
// without write (mmap or mprotect to read-execute) and that has no file is a JIT's
// or a loader's: it holds code and, often, data next to it. It is not scanned when
// it is mapped. It is mapped as a read-only view of the shared memory, and the
// first instruction fetch from a page is an access violation of kind 8, a debug
// event: patchLazy patches that page as text, maps the private copy read-execute in
// its place and the thread runs the fetch again. A page that never runs keeps the
// guest's bytes; data in a page that runs code is patched, as in any text.
//
// A lazy view is a view of the shared memory like a read-only mapping: the text
// cache and the history of text operations know text views only, and the patch of
// a page is one more text piece mapped at that time (mapText), so they need no
// record of it.

// lazyOn can be turned off (WINSTUB_LAZYTEXT=0): such code is patched when it is
// mapped, as other text.
var lazyOn = os.Getenv("WINSTUB_LAZYTEXT") != "0"

// accessKindExecute is ExceptionInformation[0] of an access violation caused by an
// instruction fetch (data execution prevention).
const accessKindExecute = 8

// patchLazy handles an instruction fetch fault at addr: if addr lies in a lazy
// view, the page holding it is patched and mapped in the view's place, and the
// thread can run the fetch again. It reports false if it is not (any more: the
// guest may have mapped something else there since) or the page could not be
// patched.
func (as *addressSpace) patchLazy(addr, rip uint64) bool {
	const page = 4096
	lo := addr &^ (page - 1)
	t0 := qpc()
	as.mu.Lock()
	defer as.mu.Unlock()
	v := as.findView(lo)
	if v == nil || !v.lazy {
		return false
	}
	content, ok := as.readStub(lo, page)
	if !ok {
		return false
	}
	if err := as.removeRange(lo, lo+page); err != nil {
		debugf("lazy page %#x: %v", lo, err)
		return false
	}
	if lazyDump {
		dumpPage("before", lo, content)
	}
	var unsure []hostarch.AddrRange
	if lazyUnsure == "1" || lazyUnsure == "file" && v.priv != nil {
		unsure = []hostarch.AddrRange{{Start: hostarch.Addr(lo), End: hostarch.Addr(lo + page)}}
	}
	// A failure leaves the page unmapped: the thread faults again, now as for any
	// address that is not mapped, and the Sentry maps it.
	if err := as.mapText(lo, lo+page, content, nil, nil, unsure); err != nil {
		debugf("lazy page %#x: %v", lo, err)
		return false
	}
	if lazyDump {
		dumpPage("after", lo, content)
	}
	debugf("lazy page %#x patched at the fetch of %#x (rip %#x)", lo, addr, rip)
	if profkeys.On {
		profkeys.Count("winstub text: lazy page patched at its first fetch", qpc()-t0)
	}
	return true
}

// Diagnostics (UPX, node platform-upx-anon-rx-segv): WINSTUB_LAZYDUMP=1 logs every
// lazy page before and after its patch; WINSTUB_LAZYUNSURE=1 judges every site of a
// lazy page with the data test of ADR 0042 (the page as one unsure range).
var (
	lazyDump   = os.Getenv("WINSTUB_LAZYDUMP") == "1"
	lazyUnsure = os.Getenv("WINSTUB_LAZYUNSURE") // "1": every lazy page; "file": those of files
)

func dumpPage(what string, lo uint64, b []byte) {
	for off := 0; off < len(b); off += 32 {
		fmt.Fprintf(os.Stderr, "LAZYDUMP %s %#x +%#04x: % x\n", what, lo, off, b[off:min(off+32, len(b))])
	}
}
