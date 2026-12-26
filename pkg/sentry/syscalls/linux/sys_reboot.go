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
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
)

// Reboot implements Linux syscall reboot(2), following kernel/reboot.c (Linux
// 6.x). The Sentry's root PID namespace plays the container's PID namespace,
// so, as in a child PID namespace, restart kills the namespace's init with
// SIGHUP, halt and power off with SIGINT, and the caller exits.
func Reboot(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	magic1 := args[0].Uint()
	magic2 := args[1].Uint()
	cmd := args[2].Uint()

	ns := t.PIDNamespace()
	if !t.HasCapabilityIn(linux.CAP_SYS_BOOT, ns.UserNamespace()) {
		return 0, nil, linuxerr.EPERM
	}
	if magic1 != linux.LINUX_REBOOT_MAGIC1 ||
		(magic2 != linux.LINUX_REBOOT_MAGIC2 && magic2 != linux.LINUX_REBOOT_MAGIC2A &&
			magic2 != linux.LINUX_REBOOT_MAGIC2B && magic2 != linux.LINUX_REBOOT_MAGIC2C) {
		return 0, nil, linuxerr.EINVAL
	}

	var sig linux.Signal
	switch cmd {
	case linux.LINUX_REBOOT_CMD_RESTART, linux.LINUX_REBOOT_CMD_RESTART2:
		sig = linux.SIGHUP
	case linux.LINUX_REBOOT_CMD_POWER_OFF, linux.LINUX_REBOOT_CMD_HALT:
		sig = linux.SIGINT
	default:
		return 0, nil, linuxerr.EINVAL
	}

	// The argument is only logged (it is why Android init gave up).
	arg := ""
	if cmd == linux.LINUX_REBOOT_CMD_RESTART2 {
		if s, err := t.CopyInString(args[3].Pointer(), 255); err == nil {
			arg = s
		}
	}
	log.Infof("reboot(2) by pid %d: cmd %#x arg %q: killing PID namespace init with %v", t.PIDNamespace().IDOfTask(t), cmd, arg, sig)

	if !ns.RebootInit(sig) {
		return 0, nil, linuxerr.EINVAL
	}
	// As reboot_pid_ns() ends in do_exit(0), the caller does not return.
	t.PrepareExit(linux.WaitStatusExit(0))
	return 0, kernel.CtrlDoExit, nil
}
