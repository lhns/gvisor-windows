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

package linux

import (
	"bytes"
	"fmt"
	"os"

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/x86asm"
)

// DynamoRIO spike (node platform-dynamorio-mode, results 3w): with GVISOR_DRSIGNALS=1
// the Sentry prints one line per candidate signal for running a program under a
// translator: anonymous memory mapped or made executable, and, when it is made
// read-execute (what winstub patches as text, ADR 0047), how many syscall
// instructions a linear sweep decodes there (what the patcher would change).
var drSignals = os.Getenv("GVISOR_DRSIGNALS") == "1"

const drSignalScanMax = 16 << 20

func drSignal(t *kernel.Task, kind string, addr hostarch.Addr, length uint64, write bool) {
	sys, pairs := -1, -1
	if !write && length > 0 {
		n := length
		if n > drSignalScanMax {
			n = drSignalScanMax
		}
		b := make([]byte, n)
		if c, err := t.CopyInBytes(addr, b); err == nil || c > 0 {
			sys = countSyscalls(b[:c])
			pairs = bytes.Count(b[:c], []byte{0x0f, 0x05})
		}
	}
	exe := ""
	if fd := t.MemoryManager().Executable(); fd != nil {
		exe = fd.MappedName(t)
		fd.DecRef(t)
	}
	fmt.Fprintf(os.Stderr, "DRSIGNAL %s pid=%d comm=%s exe=%s addr=%#x len=%d w=%v syscalls=%d pairs=%d\n",
		kind, t.ThreadGroup().ID(), t.Name(), exe, addr, length, write, sys, pairs)
}

// countSyscalls decodes b linearly, as the patcher's sweep does, skipping a byte
// where nothing decodes, and counts SYSCALL instructions.
func countSyscalls(b []byte) int {
	n := 0
	for i := 0; i < len(b); {
		in, err := x86asm.Decode(b[i:], 64)
		if err != nil || in.Len == 0 {
			i++
			continue
		}
		if in.Op == x86asm.SYSCALL {
			n++
		}
		i += in.Len
	}
	return n
}
