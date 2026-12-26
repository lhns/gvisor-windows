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

package proc

import (
	"bytes"
	"fmt"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

// unprivBPFFile is /proc/sys/kernel/unprivileged_bpf_disabled
// (bpf_unpriv_handler, Linux a79543c1): the value is the sandbox's, not the
// mount's. Present only with --ebpf.
type unprivBPFFile struct {
	kernfs.DynamicBytesFile

	reg *ebpf.Registry
}

var _ vfs.WritableDynamicBytesSource = (*unprivBPFFile)(nil)

// Generate implements vfs.DynamicBytesSource.Generate.
func (f *unprivBPFFile) Generate(ctx context.Context, buf *bytes.Buffer) error {
	_, err := fmt.Fprintf(buf, "%d\n", f.reg.Unpriv.Load())
	return err
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (f *unprivBPFFile) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	// capable(CAP_SYS_ADMIN): in the sandbox's root user namespace.
	sysAdmin := false
	if t := kernel.TaskFromContext(ctx); t != nil {
		sysAdmin = t.HasRootCapability(linux.CAP_SYS_ADMIN)
	}
	if !sysAdmin {
		return 0, linuxerr.EPERM
	}
	if offset != 0 {
		return 0, linuxerr.EINVAL
	}
	buf := make([]int32, 1)
	n, err := ParseInt32Vec(ctx, src, buf)
	if err != nil || n == 0 {
		return 0, err
	}
	if err := f.reg.SetUnpriv(buf[0], true); err != nil {
		return 0, err
	}
	return n, nil
}
