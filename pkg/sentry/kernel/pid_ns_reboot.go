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

package kernel

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
)

// RebootInit makes the init of ns die as if killed by sig, which ends the
// whole namespace (see exitChildrenLocked). It follows
// kernel/pid_namespace.c:reboot_pid_ns(), where the init gets SIGKILL and
// reports pid_ns->reboot as its termination signal. It reports false if ns
// has no init.
func (ns *PIDNamespace) RebootInit(sig linux.Signal) bool {
	ns.owner.mu.RLock()
	defer ns.owner.mu.RUnlock()
	init := ns.tasks[initTID]
	if init == nil {
		return false
	}
	sh := init.tg.signalLock()
	defer sh.mu.Unlock()
	if !init.tg.exiting {
		init.tg.exiting = true
		init.tg.exitStatus = linux.WaitStatusTerminationSignal(sig)
	}
	for t := init.tg.tasks.Front(); t != nil; t = t.Next() {
		t.killLocked() // +checklocksignore
	}
	return true
}
