// Copyright 2020 The gVisor Authors.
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

package memdev

import (
	"fmt"
	"strconv"
	"strings"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// kmsgDevMinor is the minor of /dev/kmsg (char 1:11).
const kmsgDevMinor = 11

// kmsgDevice implements vfs.Device for /dev/kmsg, following Linux
// kernel/printk/printk.c devkmsg_* (v6.x). The records are the Kernel's
// syslog, which syslog(2) and /proc/kmsg also use.
//
// Reading needs no capability: the Sentry's dmesg_restrict is always 0.
//
// +stateify savable
type kmsgDevice struct{}

// Open implements vfs.Device.Open.
func (kmsgDevice) Open(ctx context.Context, mnt *vfs.Mount, vfsd *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	k := kernel.KernelFromContext(ctx)
	if k == nil {
		return nil, linuxerr.ENXIO
	}
	fd := &kmsgFD{k: k}
	// A reader starts at the oldest record (devkmsg_open).
	fd.seq, _ = k.Syslog().SeqRange()
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), mnt, vfsd, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

// kmsgFD implements vfs.FileDescriptionImpl for /dev/kmsg.
//
// +stateify savable
type kmsgFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	k *kernel.Kernel

	// seq is the next record this reader returns.
	mu  sync.Mutex `state:"nosave"`
	seq uint64
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *kmsgFD) Release(context.Context) {}

// Read implements vfs.FileDescriptionImpl.Read: one record per read.
func (fd *kmsgFD) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	fd.mu.Lock()
	defer fd.mu.Unlock()
	rec, overwritten, ok := fd.k.Syslog().RecordAt(fd.seq)
	if !ok {
		return 0, linuxerr.ErrWouldBlock
	}
	if overwritten {
		// The record the reader was at is gone: report it once, then go on
		// from the oldest.
		fd.seq = rec.Seq
		return 0, linuxerr.EPIPE
	}
	out := formatKmsgRecord(&rec)
	if int64(len(out)) > dst.NumBytes() {
		return 0, linuxerr.EINVAL
	}
	n, err := dst.CopyOut(ctx, out)
	if n > 0 {
		fd.seq = rec.Seq + 1
	}
	return int64(n), err
}

// formatKmsgRecord is devkmsg_read's format: "pri,seq,ts_usec,flags;text\n",
// with non-printable bytes and backslash as \xNN.
func formatKmsgRecord(r *kernel.SyslogRecord) []byte {
	b := make([]byte, 0, len(r.Text)+48)
	b = fmt.Appendf(b, "%d,%d,%d,-;", r.Pri(), r.Seq, r.TimeNs/1000)
	for i := 0; i < len(r.Text); i++ {
		c := r.Text[i]
		if c < ' ' || c >= 127 || c == '\\' {
			b = fmt.Appendf(b, "\\x%02x", c)
		} else {
			b = append(b, c)
		}
	}
	return append(b, '\n')
}

// Write implements vfs.FileDescriptionImpl.Write: one record per write
// (devkmsg_write). An optional "<N>" prefix gives the priority; the default
// is facility 1 (user), level 4.
func (fd *kmsgFD) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	n := src.NumBytes()
	if n > kernel.SyslogRecordMax {
		return 0, linuxerr.EINVAL
	}
	if n == 0 {
		return 0, nil
	}
	buf := make([]byte, n)
	if _, err := src.CopyIn(ctx, buf); err != nil {
		return 0, err
	}
	text := string(buf)
	facility, level := uint8(1), uint8(4)
	if strings.HasPrefix(text, "<") {
		if end := strings.IndexByte(text, '>'); end > 1 {
			if u, err := strconv.ParseUint(text[1:end], 10, 32); err == nil {
				level = uint8(u & 7)
				// A kernel facility from userspace is made LOG_USER.
				if f := uint8(u >> 3 & 0x1fff); f != 0 {
					facility = f
				}
				text = text[end+1:]
			}
		}
	}
	text = strings.TrimSuffix(text, "\n")
	fd.k.Syslog().Emit(facility, level, text)
	return n, nil
}

// Seek implements vfs.FileDescriptionImpl.Seek (devkmsg_llseek).
func (fd *kmsgFD) Seek(ctx context.Context, offset int64, whence int32) (int64, error) {
	if offset != 0 {
		return 0, linuxerr.ESPIPE
	}
	fd.mu.Lock()
	defer fd.mu.Unlock()
	first, next := fd.k.Syslog().SeqRange()
	switch whence {
	case linux.SEEK_SET, linux.SEEK_DATA:
		// SEEK_DATA is the position of the last "clear", which the Sentry
		// does not have.
		fd.seq = first
	case linux.SEEK_END:
		fd.seq = next
	default:
		return 0, linuxerr.EINVAL
	}
	return 0, nil
}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (fd *kmsgFD) Epollable() bool { return true }

// Readiness implements waiter.Waitable.Readiness.
func (fd *kmsgFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	if mask&waiter.ReadableEvents == 0 {
		return 0
	}
	fd.mu.Lock()
	defer fd.mu.Unlock()
	if _, _, ok := fd.k.Syslog().RecordAt(fd.seq); ok {
		return waiter.ReadableEvents
	}
	return 0
}

// EventRegister implements waiter.Waitable.EventRegister.
func (fd *kmsgFD) EventRegister(e *waiter.Entry) error {
	return fd.k.Syslog().EventRegister(e)
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (fd *kmsgFD) EventUnregister(e *waiter.Entry) {
	fd.k.Syslog().EventUnregister(e)
}
