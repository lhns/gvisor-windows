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

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

// unprivUffdFile is /proc/sys/vm/unprivileged_userfaultfd (Linux 6.6
// fs/userfaultfd.c vm_userfaultfd_table: 0644, proc_dointvec_minmax 0..1). The
// value, which userfaultfd(2) reads, lives in mm.UnprivilegedUserfaultfd; it is
// not part of a checkpoint.
//
// +stateify savable
type unprivUffdFile struct {
	kernfs.DynamicBytesFile
}

var _ vfs.WritableDynamicBytesSource = (*unprivUffdFile)(nil)

// Generate implements vfs.DynamicBytesSource.Generate.
func (f *unprivUffdFile) Generate(ctx context.Context, buf *bytes.Buffer) error {
	_, err := fmt.Fprintf(buf, "%d\n", mm.UnprivilegedUserfaultfd.Load())
	return err
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (f *unprivUffdFile) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if offset != 0 {
		return 0, linuxerr.EINVAL
	}
	buf := make([]int32, 1)
	n, err := ParseInt32Vec(ctx, src, buf)
	if err != nil || n == 0 {
		return 0, err
	}
	if buf[0] < 0 || buf[0] > 1 {
		return 0, linuxerr.EINVAL
	}
	mm.UnprivilegedUserfaultfd.Store(buf[0])
	return n, nil
}
