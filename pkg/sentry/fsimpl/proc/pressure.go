// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

package proc

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/psi"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

// This file implements /proc/pressure/{cpu,memory,io}, following Linux
// kernel/sched/psi.c (v6.x) and Documentation/accounting/psi.rst. See package
// psi for what the numbers are.

// newPressureDir returns /proc/pressure.
func (fs *filesystem) newPressureDir(ctx context.Context, root *auth.Credentials) kernfs.Inode {
	return fs.newStaticDir(ctx, root, map[string]kernfs.Inode{
		"cpu":    fs.newInode(ctx, root, 0666, &pressureFile{res: psi.CPU}),
		"memory": fs.newInode(ctx, root, 0666, &pressureFile{res: psi.Memory}),
		"io":     fs.newInode(ctx, root, 0666, &pressureFile{res: psi.IO}),
	})
}

// pressureFile is one /proc/pressure file; it is its own data source.
//
// +stateify savable
type pressureFile struct {
	kernfs.DynamicBytesFile

	res psi.Resource
}

var _ dynamicInode = (*pressureFile)(nil)

// Generate implements vfs.DynamicBytesSource.Generate. cpu has a full line
// too, as since Linux 5.13.
func (f *pressureFile) Generate(ctx context.Context, buf *bytes.Buffer) error {
	some, full := psi.Read(f.res)
	for _, l := range []struct {
		name string
		s    psi.Stats
	}{{"some", some}, {"full", full}} {
		fmt.Fprintf(buf, "%s avg10=%d.%02d avg60=%d.%02d avg300=%d.%02d total=%d\n", l.name,
			l.s.Avg10/100, l.s.Avg10%100, l.s.Avg60/100, l.s.Avg60%100, l.s.Avg300/100, l.s.Avg300%100, l.s.TotalUs)
	}
	return nil
}

// Open implements kernfs.Inode.Open.
func (f *pressureFile) Open(ctx context.Context, rp *vfs.ResolvingPath, d *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd := &pressureFD{
		res: f.res,
		// psi_write: privileged triggers are those of a CAP_SYS_RESOURCE opener.
		privileged: rp.Credentials().HasRootCapability(linux.CAP_SYS_RESOURCE),
	}
	// fd is both the implementation and, with the file, the data source.
	if err := fd.InitWithImpl(fd, rp.Mount(), d, f, f.Locks(), opts.Flags, rp.Credentials()); err != nil {
		return nil, err
	}
	return fd.VFSFileDescription(), nil
}

// pressureFD is an open /proc/pressure file: it can hold one trigger, which
// polls as EPOLLPRI when it fires.
//
// +stateify savable
type pressureFD struct {
	kernfs.DynamicBytesFD

	res        psi.Resource
	privileged bool
	queue      waiter.Queue

	// trigger is not saved: a restored fd has none and polls as such.
	mu      sync.Mutex   `state:"nosave"`
	trigger *psi.Trigger `state:"nosave"`
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *pressureFD) Release(context.Context) {
	fd.mu.Lock()
	defer fd.mu.Unlock()
	if fd.trigger != nil {
		fd.trigger.Close()
		fd.trigger = nil
	}
}

// Write implements vfs.FileDescriptionImpl.Write.
func (fd *pressureFD) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	return fd.write(ctx, src)
}

// PWrite implements vfs.FileDescriptionImpl.PWrite.
func (fd *pressureFD) PWrite(ctx context.Context, src usermem.IOSequence, _ int64, opts vfs.WriteOptions) (int64, error) {
	return fd.write(ctx, src)
}

// write is psi_write: "some|full <stall_us> <window_us>" creates the fd's
// trigger. Like Linux it reads at most 32 bytes and replaces the last one by
// NUL, so callers write the string with its NUL (lmkd does).
func (fd *pressureFD) write(ctx context.Context, src usermem.IOSequence) (int64, error) {
	nbytes := src.NumBytes()
	if nbytes == 0 {
		return 0, linuxerr.EINVAL
	}
	buf := make([]byte, min(nbytes, 32))
	if _, err := src.CopyIn(ctx, buf); err != nil {
		return 0, err
	}

	fd.mu.Lock()
	defer fd.mu.Unlock()
	// One trigger per fd; Linux 7.0 reports that before the arguments.
	if fd.trigger != nil {
		return 0, linuxerr.EBUSY
	}
	kind, threshold, window, err := parsePressureTrigger(string(buf[:len(buf)-1]), fd.privileged)
	if err != nil {
		return 0, err
	}
	fd.trigger = psi.NewTrigger(fd.res, kind, threshold, window, &fd.queue)
	return nbytes, nil
}

// parsePressureTrigger is the argument checks of psi_trigger_create.
func parsePressureTrigger(s string, privileged bool) (kind psi.Kind, threshold, window time.Duration, err error) {
	// The C code reads up to a NUL with sscanf("some %u %u").
	if i := strings.IndexByte(s, 0); i >= 0 {
		s = s[:i]
	}
	f := strings.Fields(s)
	if len(f) < 3 {
		return 0, 0, 0, linuxerr.EINVAL
	}
	switch f[0] {
	case "some":
		kind = psi.Some
	case "full":
		kind = psi.Full
	default:
		return 0, 0, 0, linuxerr.EINVAL
	}
	t, err1 := strconv.ParseUint(f[1], 10, 32)
	w, err2 := strconv.ParseUint(f[2], 10, 32)
	if err1 != nil || err2 != nil {
		return 0, 0, 0, linuxerr.EINVAL
	}
	threshold, window = time.Duration(t)*time.Microsecond, time.Duration(w)*time.Microsecond
	// Linux 7.0 takes any window from 1 us for a privileged opener.
	if threshold == 0 || threshold > window {
		return 0, 0, 0, linuxerr.EINVAL
	}
	if window > psi.MaxWindow {
		return 0, 0, 0, linuxerr.EINVAL
	}
	if !privileged && window%(2*time.Second) != 0 {
		return 0, 0, 0, linuxerr.EINVAL
	}
	return kind, threshold, window, nil
}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (fd *pressureFD) Epollable() bool { return true }

// Readiness implements waiter.Waitable.Readiness (psi_trigger_poll): the
// default poll mask, plus EPOLLPRI when the trigger fired; without a trigger
// EPOLLERR and EPOLLPRI are always set.
func (fd *pressureFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	ev := waiter.ReadableEvents | waiter.WritableEvents
	fd.mu.Lock()
	defer fd.mu.Unlock()
	if fd.trigger == nil {
		ev |= waiter.EventErr | waiter.EventPri
	} else if fd.trigger.Pending() {
		ev |= waiter.EventPri
	}
	return ev & mask
}

// EventRegister implements waiter.Waitable.EventRegister.
func (fd *pressureFD) EventRegister(e *waiter.Entry) error {
	fd.queue.EventRegister(e)
	return nil
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (fd *pressureFD) EventUnregister(e *waiter.Entry) {
	fd.queue.EventUnregister(e)
}
