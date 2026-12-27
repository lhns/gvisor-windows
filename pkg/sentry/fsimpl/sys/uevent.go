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
	"strings"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/devices/loop"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

// ueventActions are the actions kobject_action_type (lib/kobject_uevent.c,
// Linux 6.x) accepts from a write to a uevent file.
var ueventActions = map[string]bool{
	"add": true, "remove": true, "change": true, "move": true,
	"online": true, "offline": true, "bind": true, "unbind": true,
}

// ueventFile is the "uevent" attribute of a device directory, following
// dev_attr_uevent in drivers/base/core.c: reading shows the device-specific
// uevent environment, writing an action synthesizes that uevent
// (kobject_synth_uevent) and multicasts it to group 1 of the uevent sockets
// of the writer's network namespace.
//
// +stateify savable
type ueventFile struct {
	kernfs.DynamicBytesFile

	// devpath is the sysfs path of the device, without /sys.
	devpath   string
	subsystem string
	// devname, major and minor are set for devices with a device node.
	devname      string
	major, minor uint32
	// loopDev, if set, supplies the environment instead (a loop device's
	// DISKSEQ changes).
	loopDev *loop.Device
	// ifEnv, if set, is the environment of a network device.
	ifEnv []string
}

var _ vfs.WritableDynamicBytesSource = (*ueventFile)(nil)

// newUeventFile returns the uevent attribute of the device at devpath.
func (fs *filesystem) newUeventFile(ctx context.Context, creds *auth.Credentials, devpath, subsystem, devname string, major, minor uint32) kernfs.Inode {
	f := &ueventFile{devpath: devpath, subsystem: subsystem, devname: devname, major: major, minor: minor}
	f.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), f, 0644)
	return f
}

// env returns the device-specific part of the uevent environment, as
// dev_uevent adds it.
func (f *ueventFile) env() []string {
	if f.loopDev != nil {
		return f.loopDev.UeventEnv()
	}
	if f.ifEnv != nil {
		return f.ifEnv
	}
	var env []string
	if f.devname != "" {
		env = append(env, fmt.Sprintf("MAJOR=%d", f.major), fmt.Sprintf("MINOR=%d", f.minor), "DEVNAME="+f.devname)
	}
	return env
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (f *ueventFile) Generate(ctx context.Context, buf *bytes.Buffer) error {
	for _, e := range f.env() {
		buf.WriteString(e + "\n")
	}
	return nil
}

// Write implements vfs.WritableDynamicBytesSource.Write.
func (f *ueventFile) Write(ctx context.Context, _ *vfs.FileDescription, src usermem.IOSequence, offset int64) (int64, error) {
	if offset != 0 {
		return 0, linuxerr.EINVAL
	}
	buf := make([]byte, src.NumBytes())
	n, err := src.CopyIn(ctx, buf)
	if err != nil {
		return 0, err
	}
	// The action is the first word; kobject_synth_uevent also accepts a
	// UUID and arguments after it, which are not carried into the event.
	action, _, _ := strings.Cut(strings.TrimSuffix(string(buf[:n]), "\n"), " ")
	if !ueventActions[action] {
		return 0, linuxerr.EINVAL
	}
	t := kernel.TaskFromContext(ctx)
	if t == nil {
		return int64(n), nil
	}
	env := append([]string{"SUBSYSTEM=" + f.subsystem}, f.env()...)
	t.NetworkNamespace().NetlinkMcastTable().Uevent(ctx, action, f.devpath, env)
	return int64(n), nil
}
