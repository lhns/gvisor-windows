// Copyright 2025 The gVisor Authors.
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

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// The network devices of sysfs, as Linux 6.6 shows them (net/core/net-sysfs.c,
// fs/sysfs/mount.c for the namespace tag): /sys/class/net/<if> is a symlink to
// /sys/devices/virtual/net/<if>, whose attributes (ifindex, address, mtu,
// flags, ...) read the device. As in Linux, the interfaces are those of the
// network namespace that mounted sysfs (filesystem.netns), and the directories
// follow them live: they are synchronized with the stack whenever they are
// looked up or opened (dynDir), so nothing runs unless someone reads them.
//
// All interfaces are virtual here; Linux links physical devices into the PCI
// tree. Attributes are read-only: a write to mtu, flags or tx_queue_len fails
// with EIO (the files have Linux's modes).
//
// Checkpoint: the directories keep the interface index and name only; the
// values are read from the stack. The namespace is not saved (see
// filesystem.netns): a restored sysfs shows the root namespace.

// netInterfaces returns the interfaces of the namespace fs was mounted in.
func (fs *filesystem) netInterfaces(ctx context.Context) map[int32]inet.Interface {
	netns := fs.netns
	if netns == nil {
		netns = kernel.KernelFromContext(ctx).RootNetworkNamespace()
	}
	if stack := netns.Stack(); stack != nil {
		return stack.Interfaces()
	}
	return nil
}

// netListSource names the children of /sys/class/net (links) and
// /sys/devices/virtual/net (device directories).
//
// +stateify savable
type netListSource struct {
	virtual bool
}

func (s *netListSource) children(ctx context.Context, d *dynDir) map[string]childSpec {
	fs, creds := d.fs, d.creds
	m := make(map[string]childSpec)
	for idx, i := range fs.netInterfaces(ctx) {
		idx, name := idx, i.Name
		if s.virtual {
			m[name] = childSpec{key: specKey{ifindex: idx, isDir: true}, make: func() kernfs.Inode {
				return fs.newNetDevDir(ctx, creds, idx, name)
			}}
			continue
		}
		m[name] = childSpec{key: specKey{ifindex: idx}, make: func() kernfs.Inode {
			return kernfs.NewStaticSymlink(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), "../../devices/virtual/net/"+name)
		}}
	}
	return m
}

// netAttrs are the attributes shown for every device, with their modes.
var netAttrs = map[string]linux.FileMode{
	"addr_len": 0444, "address": 0444, "broadcast": 0444, "carrier": 0444,
	"flags": 0644, "ifindex": 0444, "iflink": 0444, "mtu": 0644,
	"operstate": 0444, "tx_queue_len": 0644, "type": 0444,
}

// netDevSource names the children of /sys/devices/virtual/net/<name>.
//
// +stateify savable
type netDevSource struct {
	idx  int32
	name string
}

func (s *netDevSource) children(ctx context.Context, d *dynDir) map[string]childSpec {
	fs, creds := d.fs, d.creds
	key := specKey{ifindex: s.idx}
	m := make(map[string]childSpec)
	for attr, mode := range netAttrs {
		attr, mode := attr, mode
		m[attr] = childSpec{key: key, make: func() kernfs.Inode { return fs.newNetAttr(ctx, creds, s.idx, attr, mode) }}
	}
	m["uevent"] = childSpec{key: key, make: func() kernfs.Inode {
		f := &ueventFile{
			devpath:   "/devices/virtual/net/" + s.name,
			subsystem: "net",
			ifEnv:     []string{"INTERFACE=" + s.name, fmt.Sprintf("IFINDEX=%d", s.idx)},
		}
		f.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), f, 0644)
		return f
	}}
	return m
}

// netDevDir is /sys/devices/virtual/net/<name>. It is not valid once the
// interface is gone or renamed.
//
// +stateify savable
type netDevDir struct {
	dynDir
	idx  int32
	name string
}

// Valid implements kernfs.Inode.Valid.
func (d *netDevDir) Valid(ctx context.Context, parent *kernfs.Dentry, name string) bool {
	i, ok := d.fs.netInterfaces(ctx)[d.idx]
	return ok && i.Name == d.name
}

func (fs *filesystem) newNetDevDir(ctx context.Context, creds *auth.Credentials, idx int32, name string) kernfs.Inode {
	d := &netDevDir{idx: idx, name: name}
	fs.initDynDir(ctx, creds, &d.dynDir, &netDevSource{idx: idx, name: name})
	return d
}

// netAttrFile is the attribute name of the interface idx.
//
// +stateify savable
type netAttrFile struct {
	implStatFS
	kernfs.DynamicBytesFile

	fs   *filesystem
	idx  int32
	name string
}

func (fs *filesystem) newNetAttr(ctx context.Context, creds *auth.Credentials, idx int32, name string, mode linux.FileMode) kernfs.Inode {
	f := &netAttrFile{fs: fs, idx: idx, name: name}
	f.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), f, mode)
	return f
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (f *netAttrFile) Generate(ctx context.Context, buf *bytes.Buffer) error {
	i, ok := f.fs.netInterfaces(ctx)[f.idx]
	if !ok {
		return linuxerr.ENODEV
	}
	// The flags dev->flags holds: what the stack derives for ioctls (and
	// netlink) on top of them is IFF_RUNNING and IFF_LOWER_UP.
	flags := i.Flags &^ (linux.IFF_RUNNING | linux.IFF_LOWER_UP)
	addr := i.Addr
	if len(addr) == 0 {
		addr = make([]byte, 6)
	}
	switch f.name {
	case "addr_len":
		fmt.Fprintf(buf, "%d\n", len(addr))
	case "address":
		writeMAC(buf, addr)
	case "broadcast":
		// All ones, except for loopback (no IFF_BROADCAST) and devices without
		// an address, whose broadcast address is zero.
		brd := bytes.Repeat([]byte{0xff}, len(addr))
		if len(i.Addr) == 0 || i.Flags&linux.IFF_LOOPBACK != 0 {
			brd = make([]byte, len(addr))
		}
		writeMAC(buf, brd)
	case "carrier":
		// netdev carrier_show: EINVAL while the device is down.
		if i.Flags&linux.IFF_UP == 0 {
			return linuxerr.EINVAL
		}
		buf.WriteString(b2s(i.Flags&linux.IFF_RUNNING != 0))
	case "flags":
		fmt.Fprintf(buf, "%#x\n", flags)
	case "ifindex":
		fmt.Fprintf(buf, "%d\n", f.idx)
	case "iflink":
		// The peer of a veth, else the device itself.
		link := int64(i.Link)
		if link == 0 {
			link = int64(f.idx)
		}
		fmt.Fprintf(buf, "%d\n", link)
	case "mtu":
		fmt.Fprintf(buf, "%d\n", i.MTU)
	case "operstate":
		// netdev operstate_show: down while the device is down, "unknown" for
		// a device that does not track its link (loopback), else the link.
		switch {
		case i.Flags&linux.IFF_UP == 0:
			buf.WriteString("down\n")
		case i.Flags&linux.IFF_LOOPBACK != 0:
			buf.WriteString("unknown\n")
		case i.Flags&linux.IFF_RUNNING != 0:
			buf.WriteString("up\n")
		default:
			buf.WriteString("down\n")
		}
	case "tx_queue_len":
		buf.WriteString("1000\n")
	case "type":
		fmt.Fprintf(buf, "%d\n", i.DeviceType)
	}
	return nil
}

func writeMAC(buf *bytes.Buffer, addr []byte) {
	for n, b := range addr {
		if n > 0 {
			buf.WriteByte(':')
		}
		fmt.Fprintf(buf, "%02x", b)
	}
	buf.WriteByte('\n')
}

// addNetDirs adds /sys/class/net and /sys/devices/virtual/net, unless the RDMA
// topology already provides /sys/class/net.
func (fs *filesystem) addNetDirs(ctx context.Context, creds *auth.Credentials, classSub, devicesSub map[string]kernfs.Inode) {
	if _, ok := classSub["net"]; ok {
		return
	}
	classSub["net"] = fs.newDynDir(ctx, creds, &netListSource{})
	netDir := fs.newDynDir(ctx, creds, &netListSource{virtual: true})
	// /sys/devices/virtual exists (addLoopBlockDirs).
	v := devicesSub["virtual"].(*dir)
	v.IncLinks(v.OrderedChildren.Populate(map[string]kernfs.Inode{"net": netDir}))
}

var _ vfs.DynamicBytesSource = (*netAttrFile)(nil)
