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

package sys

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/devices/loop"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
)

// The block device entries of loop devices (ADR 0078), as Linux 6.8 shows
// them (block/genhd.c, block/blk-sysfs.c, block/blk-mq-sysfs.c and the loop
// group of drivers/block/loop.c): /sys/block/loopN and
// /sys/class/block/loopN (symlinks) and /sys/devices/virtual/block/loopN,
// with the attributes apexd reads and writes (queue/read_ahead_kb,
// queue/scheduler, queue/nr_requests, mq/0/nr_tags) and the loop/ group that
// exists while the device is bound. The devices come and go at run time, so
// these directories are synchronized with the loop registry whenever they are
// looked up or opened.

// childSpec describes a child that a dynDir should have. A child is replaced
// when its key changes.
type childSpec struct {
	key  any
	make func() kernfs.Inode
}

// dynDir is a directory whose children follow want().
type dynDir struct {
	dir
	fs   *filesystem
	want func() map[string]childSpec

	// mu protects have.
	mu   sync.Mutex
	have map[string]any
}

var _ kernfs.Inode = (*dynDir)(nil)

func (fs *filesystem) newDynDir(ctx context.Context, creds *auth.Credentials, want func() map[string]childSpec) *dynDir {
	d := &dynDir{}
	fs.initDynDir(ctx, creds, d, want)
	return d
}

func (fs *filesystem) initDynDir(ctx context.Context, creds *auth.Credentials, d *dynDir, want func() map[string]childSpec) {
	d.fs, d.want, d.have = fs, want, make(map[string]any)
	d.InodeAttrs.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), linux.ModeDirectory|defaultSysDirMode)
	d.OrderedChildren.Init(kernfs.OrderedChildrenOptions{})
	d.InitRefs()
}

// sync makes the children of d those in d.want().
func (d *dynDir) sync(ctx context.Context) {
	want := d.want()
	d.mu.Lock()
	defer d.mu.Unlock()
	for name, key := range d.have {
		if w, ok := want[name]; !ok || w.key != key {
			if d.OrderedChildren.RemoveStatic(ctx, name) == nil {
				// Names are only ever directories or symlinks here; a removed
				// directory takes its link.
				if _, isDir := key.(dirKey); isDir {
					d.DecLinks()
				}
			}
			delete(d.have, name)
		}
	}
	for name, w := range want {
		if _, ok := d.have[name]; ok {
			continue
		}
		child := w.make()
		d.IncLinks(d.OrderedChildren.Populate(map[string]kernfs.Inode{name: child}))
		d.have[name] = w.key
	}
}

// dirKey marks the key of a child that is a directory.
type dirKey struct{ key any }

// Lookup implements kernfs.Inode.Lookup.
func (d *dynDir) Lookup(ctx context.Context, name string) (kernfs.Inode, error) {
	d.sync(ctx)
	return d.dir.Lookup(ctx, name)
}

// Open implements kernfs.Inode.Open.
func (d *dynDir) Open(ctx context.Context, rp *vfs.ResolvingPath, kd *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	d.sync(ctx)
	return d.dir.Open(ctx, rp, kd, opts)
}

// HasChildren implements kernfs.Inode.HasChildren.
func (d *dynDir) HasChildren() bool { return true }

// attrFile is a file whose content is get() and which, if set is not nil,
// can be written.
type attrFile struct {
	implStatFS
	kernfs.DynamicBytesFile

	get func() string
	set func(string) error
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (f *attrFile) Generate(ctx context.Context, buf *bytes.Buffer) error {
	buf.WriteString(f.get())
	return nil
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (f *attrFile) Write(ctx context.Context, fd *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if f.set == nil {
		return 0, linuxerr.EACCES
	}
	buf := make([]byte, min(src.NumBytes(), 256))
	n, err := src.CopyIn(ctx, buf)
	if err != nil {
		return 0, err
	}
	if err := f.set(strings.TrimSpace(string(buf[:n]))); err != nil {
		return 0, err
	}
	return int64(n), nil
}

func (fs *filesystem) newAttr(ctx context.Context, creds *auth.Credentials, get func() string, set func(string) error) kernfs.Inode {
	f := &attrFile{get: get, set: set}
	mode := defaultSysMode
	if set != nil {
		mode = 0644
	}
	f.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), f, mode)
	return f
}

// loopDevDir is /sys/devices/virtual/block/loopN. It is not valid once the
// device is removed.
type loopDevDir struct {
	dynDir
	dev *loop.Device
}

// Valid implements kernfs.Inode.Valid.
func (d *loopDevDir) Valid(ctx context.Context, parent *kernfs.Dentry, name string) bool {
	return d.dev.Exists()
}

// intSetter returns a setter for a decimal attribute.
func intSetter(set func(int)) func(string) error {
	return func(s string) error {
		v, err := strconv.Atoi(s)
		if err != nil || v < 0 {
			return linuxerr.EINVAL
		}
		set(v)
		return nil
	}
}

func (fs *filesystem) newLoopDevDir(ctx context.Context, creds *auth.Credentials, dev *loop.Device) kernfs.Inode {
	attr := func(get func() string, set func(string) error) childSpec {
		return childSpec{key: 0, make: func() kernfs.Inode { return fs.newAttr(ctx, creds, get, set) }}
	}
	sub := func(children map[string]childSpec) childSpec {
		return childSpec{key: dirKey{0}, make: func() kernfs.Inode {
			return fs.newDynDir(ctx, creds, func() map[string]childSpec { return children })
		}}
	}
	sectors := func() string { return fmt.Sprintf("%d\n", dev.Info().SizeBytes/512) }
	loopAttrs := func() map[string]childSpec {
		info := dev.Info
		b2s := func(b bool) string {
			if b {
				return "1\n"
			}
			return "0\n"
		}
		return map[string]childSpec{
			"backing_file": attr(func() string { return info().BackingFile + "\n" }, nil),
			"offset":       attr(func() string { return fmt.Sprintf("%d\n", info().Offset) }, nil),
			"sizelimit":    attr(func() string { return fmt.Sprintf("%d\n", info().SizeLimit) }, nil),
			"autoclear":    attr(func() string { return b2s(info().Autoclear) }, nil),
			"partscan":     attr(func() string { return b2s(info().PartScan) }, nil),
			"dio":          attr(func() string { return b2s(info().DirectIO) }, nil),
		}
	}
	d := &loopDevDir{dev: dev}
	fs.initDynDir(ctx, creds, &d.dynDir, func() map[string]childSpec {
		m := map[string]childSpec{
			"dev":  attr(func() string { return fmt.Sprintf("%d:%d\n", loop.Major, dev.Index()) }, nil),
			"size": attr(sectors, nil),
			"ro": attr(func() string {
				if dev.Info().ReadOnly {
					return "1\n"
				}
				return "0\n"
			}, nil),
			"removable": attr(func() string { return "0\n" }, nil),
			"queue": sub(map[string]childSpec{
				"read_ahead_kb":      attr(func() string { return fmt.Sprintf("%d\n", dev.Info().ReadAheadKB) }, intSetter(dev.SetReadAheadKB)),
				"nr_requests":        attr(func() string { return fmt.Sprintf("%d\n", dev.Info().NrRequests) }, intSetter(dev.SetNrRequests)),
				"scheduler":          attr(func() string { return "[none] mq-deadline kyber bfq\n" }, func(string) error { return nil }),
				"logical_block_size": attr(func() string { return fmt.Sprintf("%d\n", dev.Info().BlockSize) }, nil),
				"rotational":         attr(func() string { return "0\n" }, nil),
			}),
			"mq": sub(map[string]childSpec{
				"0": sub(map[string]childSpec{
					"nr_tags": attr(func() string { return fmt.Sprintf("%d\n", dev.Info().NrRequests) }, nil),
				}),
			}),
		}
		if dev.Info().Bound {
			m["loop"] = sub(loopAttrs())
		}
		return m
	})
	// A loop directory exists only while bound, so its key follows the state.
	return d
}

// newLoopBlockDir returns a directory of the loop devices: for each device
// childFor(dev) is the entry.
func (fs *filesystem) newLoopBlockDir(ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, childFor func(*loop.Device) kernfs.Inode, isDir bool) kernfs.Inode {
	return fs.newDynDir(ctx, creds, func() map[string]childSpec {
		m := make(map[string]childSpec)
		for _, dev := range loop.Devices(vfsObj) {
			dev := dev
			var key any = dev
			if isDir {
				key = dirKey{dev}
			}
			m[fmt.Sprintf("loop%d", dev.Index())] = childSpec{key: key, make: func() kernfs.Inode { return childFor(dev) }}
		}
		return m
	})
}

// addLoopBlockDirs adds the loop block devices to /sys/class/block and
// /sys/devices/virtual/block; the caller puts newLoopBlockDir's result at
// /sys/block.
func (fs *filesystem) addLoopBlockDirs(ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem, classSub, devicesSub map[string]kernfs.Inode) {
	link := func(prefix string) func(*loop.Device) kernfs.Inode {
		return func(dev *loop.Device) kernfs.Inode {
			return kernfs.NewStaticSymlink(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), fmt.Sprintf("%sdevices/virtual/block/loop%d", prefix, dev.Index()))
		}
	}
	classSub["block"] = fs.newLoopBlockDir(ctx, creds, vfsObj, link("../../"), false)
	blockDir := fs.newLoopBlockDir(ctx, creds, vfsObj, func(dev *loop.Device) kernfs.Inode { return fs.newLoopDevDir(ctx, creds, dev) }, true)
	if v, ok := devicesSub["virtual"].(*dir); ok {
		// /sys/devices/virtual exists for the DMI entries.
		v.IncLinks(v.OrderedChildren.Populate(map[string]kernfs.Inode{"block": blockDir}))
	} else {
		devicesSub["virtual"] = fs.newDir(ctx, creds, defaultSysDirMode, map[string]kernfs.Inode{"block": blockDir})
	}
}

// newSysBlockDir returns /sys/block.
func (fs *filesystem) newSysBlockDir(ctx context.Context, creds *auth.Credentials, vfsObj *vfs.VirtualFilesystem) kernfs.Inode {
	return fs.newLoopBlockDir(ctx, creds, vfsObj, func(dev *loop.Device) kernfs.Inode {
		return kernfs.NewStaticSymlink(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), fmt.Sprintf("../devices/virtual/block/loop%d", dev.Index()))
	}, false)
}
