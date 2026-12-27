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
	"path"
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
//
// Checkpoint: the directories hold no closures, only what is needed to build
// their children again (dynSource), so they save as they are; a restored
// registry has the same devices, all unbound (see package loop).

// childSpec describes a child that a dynDir should have. A child is replaced
// when its key changes.
type childSpec struct {
	key  specKey
	make func() kernfs.Inode
}

// specKey identifies a child: the device it belongs to (a loop device or a
// network interface) and whether it is a
// directory (as opposed to a file or link).
//
// +stateify savable
type specKey struct {
	dev     *loop.Device
	ifindex int32 // network interface (net.go), else 0
	isDir   bool
}

// dynSource says which children a dynDir has.
type dynSource interface {
	children(ctx context.Context, d *dynDir) map[string]childSpec
}

// dynDir is a directory whose children follow src.
//
// +stateify savable
type dynDir struct {
	dir
	fs    *filesystem
	creds *auth.Credentials
	src   dynSource

	// mu protects have.
	mu   sync.Mutex `state:"nosave"`
	have map[string]specKey
}

var _ kernfs.Inode = (*dynDir)(nil)

func (fs *filesystem) newDynDir(ctx context.Context, creds *auth.Credentials, src dynSource) *dynDir {
	d := &dynDir{}
	fs.initDynDir(ctx, creds, d, src)
	return d
}

func (fs *filesystem) initDynDir(ctx context.Context, creds *auth.Credentials, d *dynDir, src dynSource) {
	d.fs, d.creds, d.src, d.have = fs, creds, src, make(map[string]specKey)
	d.InodeAttrs.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), linux.ModeDirectory|defaultSysDirMode)
	d.OrderedChildren.Init(kernfs.OrderedChildrenOptions{})
	d.InitRefs()
}

// sync makes the children of d those that d.src names.
func (d *dynDir) sync(ctx context.Context) {
	want := d.src.children(ctx, d)
	d.mu.Lock()
	defer d.mu.Unlock()
	for name, key := range d.have {
		if w, ok := want[name]; !ok || w.key != key {
			if d.OrderedChildren.RemoveStatic(ctx, name) == nil && key.isDir {
				// A removed directory takes its link.
				d.DecLinks()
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

// attrFile is the attribute name of dev; see attrGet and attrSet.
//
// +stateify savable
type attrFile struct {
	implStatFS
	kernfs.DynamicBytesFile

	dev  *loop.Device
	name string
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (f *attrFile) Generate(ctx context.Context, buf *bytes.Buffer) error {
	buf.WriteString(attrGet(f.dev, f.name))
	return nil
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (f *attrFile) Write(ctx context.Context, fd *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if !attrWritable(f.name) {
		return 0, linuxerr.EACCES
	}
	buf := make([]byte, min(src.NumBytes(), 256))
	n, err := src.CopyIn(ctx, buf)
	if err != nil {
		return 0, err
	}
	if err := attrSet(f.dev, f.name, strings.TrimSpace(string(buf[:n]))); err != nil {
		return 0, err
	}
	return int64(n), nil
}

func (fs *filesystem) newAttr(ctx context.Context, creds *auth.Credentials, dev *loop.Device, name string) kernfs.Inode {
	f := &attrFile{dev: dev, name: name}
	mode := defaultSysMode
	if attrWritable(name) {
		mode = 0644
	}
	f.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), f, mode)
	return f
}

func b2s(b bool) string {
	if b {
		return "1\n"
	}
	return "0\n"
}

// attrGet returns the content of attribute name (a path below the device
// directory) of dev.
func attrGet(dev *loop.Device, name string) string {
	info := dev.Info()
	switch name {
	case "dev":
		return fmt.Sprintf("%d:%d\n", loop.Major, dev.Index())
	case "size":
		return fmt.Sprintf("%d\n", info.SizeBytes/512)
	case "ro":
		return b2s(info.ReadOnly)
	case "removable", "queue/rotational":
		return "0\n"
	case "queue/read_ahead_kb":
		return fmt.Sprintf("%d\n", info.ReadAheadKB)
	case "queue/nr_requests", "mq/0/nr_tags":
		return fmt.Sprintf("%d\n", info.NrRequests)
	case "queue/scheduler":
		return "[none] mq-deadline kyber bfq\n"
	case "queue/logical_block_size":
		return fmt.Sprintf("%d\n", info.BlockSize)
	case "loop/backing_file":
		return info.BackingFile + "\n"
	case "loop/offset":
		return fmt.Sprintf("%d\n", info.Offset)
	case "loop/sizelimit":
		return fmt.Sprintf("%d\n", info.SizeLimit)
	case "loop/autoclear":
		return b2s(info.Autoclear)
	case "loop/partscan":
		return b2s(info.PartScan)
	case "loop/dio":
		return b2s(info.DirectIO)
	}
	return ""
}

func attrWritable(name string) bool {
	switch name {
	case "queue/read_ahead_kb", "queue/nr_requests", "queue/scheduler":
		return true
	}
	return false
}

// attrSet writes a writable attribute of dev.
func attrSet(dev *loop.Device, name, val string) error {
	if name == "queue/scheduler" {
		return nil
	}
	v, err := strconv.Atoi(val)
	if err != nil || v < 0 {
		return linuxerr.EINVAL
	}
	if name == "queue/read_ahead_kb" {
		dev.SetReadAheadKB(v)
	} else {
		dev.SetNrRequests(v)
	}
	return nil
}

// loopDevDir is /sys/devices/virtual/block/loopN. It is not valid once the
// device is removed.
//
// +stateify savable
type loopDevDir struct {
	dynDir
	dev *loop.Device
}

// Valid implements kernfs.Inode.Valid.
func (d *loopDevDir) Valid(ctx context.Context, parent *kernfs.Dentry, name string) bool {
	return d.dev.Exists()
}

// devSource names the children of loopN (path "") and of its subdirectories
// queue, mq, mq/0 and loop (path is the directory below loopN).
//
// +stateify savable
type devSource struct {
	dev  *loop.Device
	path string
}

func (s *devSource) children(ctx context.Context, d *dynDir) map[string]childSpec {
	fs, creds := d.fs, d.creds
	attr := func(names ...string) map[string]childSpec {
		m := make(map[string]childSpec)
		for _, n := range names {
			full := path.Join(s.path, n)
			m[n] = childSpec{key: specKey{dev: s.dev}, make: func() kernfs.Inode { return fs.newAttr(ctx, creds, s.dev, full) }}
		}
		return m
	}
	sub := func(m map[string]childSpec, name string) {
		full := path.Join(s.path, name)
		m[name] = childSpec{key: specKey{dev: s.dev, isDir: true}, make: func() kernfs.Inode {
			return fs.newDynDir(ctx, creds, &devSource{dev: s.dev, path: full})
		}}
	}
	switch s.path {
	case "":
		m := attr("dev", "size", "ro", "removable")
		m["uevent"] = childSpec{key: specKey{dev: s.dev}, make: func() kernfs.Inode { return fs.newLoopUeventFile(ctx, creds, s.dev) }}
		sub(m, "queue")
		sub(m, "mq")
		if s.dev.Info().Bound {
			sub(m, "loop")
		}
		return m
	case "queue":
		return attr("read_ahead_kb", "nr_requests", "scheduler", "logical_block_size", "rotational")
	case "mq":
		m := map[string]childSpec{}
		sub(m, "0")
		return m
	case "mq/0":
		return attr("nr_tags")
	case "loop":
		return attr("backing_file", "offset", "sizelimit", "autoclear", "partscan", "dio")
	}
	return nil
}

func (fs *filesystem) newLoopDevDir(ctx context.Context, creds *auth.Credentials, dev *loop.Device) kernfs.Inode {
	d := &loopDevDir{dev: dev}
	fs.initDynDir(ctx, creds, &d.dynDir, &devSource{dev: dev})
	return d
}

// newLoopUeventFile returns the uevent file of dev.
func (fs *filesystem) newLoopUeventFile(ctx context.Context, creds *auth.Credentials, dev *loop.Device) kernfs.Inode {
	f := &ueventFile{devpath: dev.DevPath(), subsystem: "block", loopDev: dev}
	f.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), f, 0644)
	return f
}

// Kinds of listSource: the directories of all loop devices.
const (
	listClass   = iota // /sys/class/block: links to devices/virtual/block
	listSys            // /sys/block: links
	listVirtual        // /sys/devices/virtual/block: the device directories
)

// listSource names the children of a directory of the loop devices.
//
// +stateify savable
type listSource struct {
	kind int
}

func (s *listSource) children(ctx context.Context, d *dynDir) map[string]childSpec {
	fs, creds := d.fs, d.creds
	m := make(map[string]childSpec)
	for _, dev := range loop.Devices(fs.VFSFilesystem().VirtualFilesystem()) {
		dev := dev
		name := fmt.Sprintf("loop%d", dev.Index())
		switch s.kind {
		case listVirtual:
			m[name] = childSpec{key: specKey{dev: dev, isDir: true}, make: func() kernfs.Inode { return fs.newLoopDevDir(ctx, creds, dev) }}
		default:
			target := "../devices/virtual/block/" + name
			if s.kind == listClass {
				target = "../../devices/virtual/block/" + name
			}
			m[name] = childSpec{key: specKey{dev: dev}, make: func() kernfs.Inode {
				return kernfs.NewStaticSymlink(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), target)
			}}
		}
	}
	return m
}

// addLoopBlockDirs adds the loop block devices to /sys/class/block and
// /sys/devices/virtual/block; the caller puts newSysBlockDir's result at
// /sys/block.
func (fs *filesystem) addLoopBlockDirs(ctx context.Context, creds *auth.Credentials, classSub, devicesSub map[string]kernfs.Inode) {
	classSub["block"] = fs.newDynDir(ctx, creds, &listSource{kind: listClass})
	blockDir := fs.newDynDir(ctx, creds, &listSource{kind: listVirtual})
	if v, ok := devicesSub["virtual"].(*dir); ok {
		// /sys/devices/virtual exists for the DMI entries.
		v.IncLinks(v.OrderedChildren.Populate(map[string]kernfs.Inode{"block": blockDir}))
	} else {
		devicesSub["virtual"] = fs.newDir(ctx, creds, defaultSysDirMode, map[string]kernfs.Inode{"block": blockDir})
	}
}

// newSysBlockDir returns /sys/block.
func (fs *filesystem) newSysBlockDir(ctx context.Context, creds *auth.Credentials) kernfs.Inode {
	return fs.newDynDir(ctx, creds, &listSource{kind: listSys})
}
