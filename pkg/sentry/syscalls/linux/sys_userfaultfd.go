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
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/userfaultfd"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/mm"
)

// Userfaultfd implements Linux syscall userfaultfd(2) (ADR 0081; Linux 6.6
// fs/userfaultfd.c).
func Userfaultfd(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	flags := args[0].Int()
	// userfaultfd_syscall_allowed: a user-mode-only fd is always allowed; one
	// that could handle kernel faults needs CAP_SYS_PTRACE or the sysctl. (The
	// Sentry never serves kernel-mode faults, so the flag changes nothing else.)
	if flags&linux.UFFD_USER_MODE_ONLY == 0 && !t.HasRootCapability(linux.CAP_SYS_PTRACE) &&
		mm.UnprivilegedUserfaultfd.Load() == 0 {
		return 0, nil, linuxerr.EPERM
	}
	fd, err := userfaultfd.NewForTask(t, flags)
	return uintptr(fd), nil, err
}
