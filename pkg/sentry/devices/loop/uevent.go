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

package loop

import (
	"fmt"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
)

// Uevents of loop devices, as lib/kobject_uevent.c and drivers/block/loop.c
// of Linux 6.8 send them to group 1 of the uevent sockets: "add" when a device
// is created (loop_add), "remove" when it is removed (loop_remove) and
// "change" when it gets bound (loop_configure) and, twice, when it gets
// unbound (__loop_clr_fd; the second has DISK_MEDIA_CHANGE=1 and is followed by
// a new DISKSEQ), as the native kernel was seen to send them.
// Omitted: the change events of LOOP_SET_STATUS64 and LOOP_SET_CAPACITY, and
// the bdi device's own add and remove events.

// DevPath returns the sysfs path of d, without /sys.
func (d *Device) DevPath() string {
	return fmt.Sprintf("/devices/virtual/block/loop%d", d.idx)
}

// UeventEnv returns the device-specific uevent environment of d, which is also
// the content of its uevent file: dev_uevent() and block_uevent().
func (d *Device) UeventEnv() []string {
	return []string{
		fmt.Sprintf("MAJOR=%d", Major),
		fmt.Sprintf("MINOR=%d", d.idx),
		fmt.Sprintf("DEVNAME=loop%d", d.idx),
		"DEVTYPE=disk",
		fmt.Sprintf("DISKSEQ=%d", d.diskseq.Load()),
	}
}

// unbound sends the uevents of an unbound device.
func (d *Device) unbound(ctx context.Context) {
	d.uevent(ctx, "change")
	d.uevent(ctx, "change", "DISK_MEDIA_CHANGE=1")
	d.diskseq.Store(d.reg.diskseq.Add(1))
}

// uevent multicasts a uevent of d to the network namespace of the task that
// does the operation (the root one if there is none). It does not hold locks
// of the loop package.
func (d *Device) uevent(ctx context.Context, action string, extra ...string) {
	var netns interface {
		Uevent(context.Context, string, string, []string)
	}
	if t := kernel.TaskFromContext(ctx); t != nil {
		netns = t.NetworkNamespace().NetlinkMcastTable()
	} else if k := kernel.KernelFromContext(ctx); k != nil {
		netns = k.RootNetworkNamespace().NetlinkMcastTable()
	} else {
		return
	}
	netns.Uevent(ctx, action, d.DevPath(), append(append([]string{"SUBSYSTEM=block"}, extra...), d.UeventEnv()...))
}
