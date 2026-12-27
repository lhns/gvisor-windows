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

// Package loop implements read-only loop devices: /dev/loop-control and the
// block devices loopN (major 7) that serve the contents of a file, at an
// offset and up to a size limit, as a block device (ADR 0078). It follows
// drivers/block/loop.c of Linux 6.8 (loop_configure, loop_clr_fd,
// loop_set_status, loop_get_status, loop_control_ioctl, loop_probe), for the part that Android's apexd
// uses to activate APEX images: LOOP_CONFIGURE and the legacy
// LOOP_SET_FD/LOOP_SET_STATUS64, LOOP_GET_STATUS64, LOOP_CLR_FD,
// LOOP_SET_BLOCK_SIZE, LOOP_SET_DIRECT_IO, and the loop-control ioctls.
//
// Every loop device is read-only: Linux makes a loop device read-only when
// its backing file is not open for writing or LO_FLAGS_READ_ONLY is asked
// for; a request for a writable device on a writable backing file fails
// with EINVAL here, as writes to the backing file are not implemented.
//
// A filesystem driver reads from a loop device through OpenSource.
//
// Checkpoint: devices without a binding save and restore as they are. A bound
// device holds a file description and a context, which cannot be saved, so
// PrepareSave refuses a checkpoint while any device is bound (a mounted
// ext filesystem holds a bound device, so it is covered too).
//
// Lock order:
//
//	registry.mu
//	  Device.mu
package loop

import (
	goContext "context"
	"fmt"
	"io"
	"sort"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
)

const (
	// Major is the block major number of loop devices (LOOP_MAJOR).
	Major = 7

	controlMajor = 10
	controlMinor = 237 // LOOP_CTRL_MINOR

	// maxLoopIndex bounds the device numbers (the minor is 20 bits).
	maxLoopIndex = 1<<20 - 1

	// maxLoopDevices caps how many devices exist at once. Linux has no such
	// cap, but each device costs Sentry memory outside the container's
	// accounting; apexd needs about 40.
	maxLoopDevices = 4096
)

// LO_FLAGS_* of linux/loop.h.
const (
	loFlagsReadOnly  = 1
	loFlagsAutoclear = 4
	loFlagsPartscan  = 8
	loFlagsDirectIO  = 16

	// Flags that LOOP_SET_STATUS64 and LOOP_CONFIGURE take from the caller.
	settableFlags  = loFlagsAutoclear | loFlagsPartscan | loFlagsDirectIO
	configureFlags = settableFlags | loFlagsReadOnly

	loNameSize = 64
)

// registry is the set of loop devices of one VFS (one sandbox).
//
// +stateify savable
type registry struct {
	vfsObj *vfs.VirtualFilesystem

	mu   sync.Mutex `state:"nosave"`
	devs map[uint32]*Device
	// diskseq is the last DISKSEQ handed out (block/genhd.c: diskseq).
	diskseq atomicbitops.Uint64
}

var (
	registriesMu sync.Mutex
	registries   = make(map[*vfs.VirtualFilesystem]*registry)
)

func registryFor(vfsObj *vfs.VirtualFilesystem) *registry {
	registriesMu.Lock()
	defer registriesMu.Unlock()
	return registries[vfsObj]
}

// initialDevices is the number of loop devices that exist at boot.
const initialDevices = 8

// Register registers /dev/loop-control (misc 10:237) with vfsObj. The block
// devices are registered when they are added.
func Register(vfsObj *vfs.VirtualFilesystem) error {
	reg := &registry{vfsObj: vfsObj, devs: make(map[uint32]*Device)}
	// A booted Linux has loop0..loop7 (loop_init(), max_loop default 8; apexd
	// expects LOOP_CTL_ADD of them to fail with EEXIST). Their add uevents
	// predate any listener.
	for i := int64(0); i < initialDevices; i++ {
		if _, err := reg.addLocked(i); err != nil {
			return err
		}
	}
	reg.attach()
	// 7:0 is registered for its name in /proc/devices.
	if err := vfsObj.RegisterDevice(vfs.BlockDevice, Major, 0, &blockDevice{reg: reg, idx: 0}, &vfs.RegisterDeviceOptions{GroupName: "loop"}); err != nil {
		return err
	}
	return vfsObj.RegisterDevice(vfs.CharDevice, controlMajor, controlMinor, &controlDevice{reg: reg}, &vfs.RegisterDeviceOptions{
		GroupName: "misc",
		Pathname:  "loop-control",
		FilePerms: 0660,
	})
}

// attach makes r the registry of its VFS. Opening any loop node creates the
// device (loop_probe()), which the prober does. Neither is saved, so restore
// attaches again.
func (r *registry) attach() {
	registriesMu.Lock()
	registries[r.vfsObj] = r
	registriesMu.Unlock()
	r.vfsObj.RegisterDeviceProber(vfs.BlockDevice, Major, func(minor uint32) vfs.Device {
		if minor > maxLoopIndex {
			return nil
		}
		return &blockDevice{reg: r, idx: minor}
	})
}

// afterLoad is called by stateify.
func (r *registry) afterLoad(goContext.Context) { r.attach() }

// PrepareSave implements vfs.DeviceSaveExtension.PrepareSave for block
// device 7:0, which stands for the registry.
func (bd *blockDevice) PrepareSave(context.Context) error {
	return bd.reg.prepareSave()
}

func (r *registry) prepareSave() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, d := range r.devs {
		d.mu.Lock()
		bound := d.bound != nil
		d.mu.Unlock()
		if bound {
			return fmt.Errorf("loop%d is bound to a file: checkpoint is not supported while a loop device is bound or an ext filesystem is mounted from one", d.idx)
		}
	}
	return nil
}

// add creates the loop device idx. If idx is negative, the lowest free index
// is used. Returns EEXIST if it exists.
func (r *registry) add(ctx context.Context, idx int64) (*Device, error) {
	r.mu.Lock()
	d, err := r.addLocked(idx)
	r.mu.Unlock()
	if err == nil {
		d.uevent(ctx, "add")
	}
	return d, err
}

// addLocked never calls the VFS: the device registry of the VFS is read-locked
// while a device is opened, and opening (getOrProbe) takes r.mu.
func (r *registry) addLocked(idx int64) (*Device, error) {
	if idx < 0 {
		idx = 0
		for r.devs[uint32(idx)] != nil {
			idx++
		}
	}
	if idx > maxLoopIndex {
		return nil, linuxerr.ENOSPC
	}
	if r.devs[uint32(idx)] != nil {
		return nil, linuxerr.EEXIST
	}
	if len(r.devs) >= maxLoopDevices {
		return nil, linuxerr.ENOSPC
	}
	d := &Device{reg: r, idx: uint32(idx), blockSize: 512, readAheadKB: 128, nrRequests: 128}
	d.diskseq.Store(r.diskseq.Add(1))
	r.devs[uint32(idx)] = d
	return d, nil
}

// remove removes the loop device idx: ENODEV if there is none, EBUSY if it is
// bound or open.
func (r *registry) remove(ctx context.Context, idx uint32) error {
	d, err := r.removeLocked(idx)
	if err == nil {
		d.uevent(ctx, "remove")
	}
	return err
}

func (r *registry) removeLocked(idx uint32) (*Device, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	d := r.devs[idx]
	if d == nil {
		return nil, linuxerr.ENODEV
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.bound != nil || d.openers > 0 {
		return nil, linuxerr.EBUSY
	}
	delete(r.devs, idx)
	return d, nil
}

// getFree returns the lowest unbound device, adding one if there is none.
func (r *registry) getFree(ctx context.Context) (*Device, error) {
	r.mu.Lock()
	idxs := make([]uint32, 0, len(r.devs))
	for i := range r.devs {
		idxs = append(idxs, i)
	}
	sort.Slice(idxs, func(a, b int) bool { return idxs[a] < idxs[b] })
	for _, i := range idxs {
		d := r.devs[i]
		d.mu.Lock()
		free := d.bound == nil
		d.mu.Unlock()
		if free {
			r.mu.Unlock()
			return d, nil
		}
	}
	d, err := r.addLocked(-1)
	r.mu.Unlock()
	if err == nil {
		d.uevent(ctx, "add")
	}
	return d, err
}

// getOrProbe returns the loop device idx, adding it if it does not exist:
// like Linux up to 6.8 (loop_probe()), opening a block device of the loop
// major creates it. The block devices of the loop major resolve to the
// registry through the prober registered in Register, so a removed device can
// be added again without touching the VFS.
func (r *registry) getOrProbe(ctx context.Context, idx uint32) (*Device, error) {
	r.mu.Lock()
	if d := r.devs[idx]; d != nil {
		r.mu.Unlock()
		return d, nil
	}
	d, err := r.addLocked(int64(idx))
	r.mu.Unlock()
	if err == nil {
		d.uevent(ctx, "add")
	}
	return d, err
}

func (r *registry) get(idx uint32) *Device {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.devs[idx]
}

// Devices returns the loop devices of vfsObj in index order, for sysfs.
func Devices(vfsObj *vfs.VirtualFilesystem) []*Device {
	r := registryFor(vfsObj)
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	ds := make([]*Device, 0, len(r.devs))
	for _, d := range r.devs {
		ds = append(ds, d)
	}
	sort.Slice(ds, func(a, b int) bool { return ds[a].idx < ds[b].idx })
	return ds
}

// LookupDevice returns the loop device idx of vfsObj, or nil.
func LookupDevice(vfsObj *vfs.VirtualFilesystem, idx uint32) *Device {
	if r := registryFor(vfsObj); r != nil {
		return r.get(idx)
	}
	return nil
}

// binding is what a loop device is bound to. It is immutable; changes (size
// limit and offset, block size) replace it.
type binding struct {
	file *vfs.FileDescription // holds a reference
	kctx context.Context      // the context the backing file is read with

	path     string           // pathname of the backing file, for sysfs
	fileName [loNameSize]byte // lo_crypt_name is not kept, as in Linux 6.x
	lo       loopStat         // the backing file's identity, for LOOP_GET_STATUS64

	offset, sizeLimit uint64
	size              uint64 // bytes the device exposes: a multiple of 512
	flags             uint32
	blockSize         uint32
}

// loopStat is the identity of the backing file.
type loopStat struct {
	dev, ino, rdev uint64
}

// Device is a loop device.
//
// +stateify savable
type Device struct {
	reg *registry
	idx uint32

	// mu protects the fields below.
	mu sync.Mutex `state:"nosave"`
	// bound is nil if the device is unbound. It is always nil in a
	// checkpoint (see prepareSave).
	bound *binding `state:"nosave"`
	// diskseq is DISKSEQ of the uevent environment: a number from the
	// registry at creation, replaced at each LOOP_CONFIGURE (as
	// disk_force_media_change does in Linux).
	diskseq atomicbitops.Uint64
	// openers counts open file descriptions of the device and holds of
	// filesystems mounted from it.
	openers int
	// Read-only sysfs attributes with a value (Linux has more; these are the
	// ones apexd writes).
	readAheadKB, nrRequests int
	blockSize               uint32 // while unbound only
}

// Index returns N of loopN.
func (d *Device) Index() uint32 { return d.idx }

// Info is a snapshot of the state of a loop device.
type Info struct {
	Bound                   bool
	ReadOnly, Autoclear     bool
	PartScan, DirectIO      bool
	BackingFile             string
	Offset, SizeLimit       uint64
	SizeBytes               uint64
	BlockSize               uint32
	ReadAheadKB, NrRequests int
}

// Info returns a snapshot of d.
func (d *Device) Info() Info {
	d.mu.Lock()
	defer d.mu.Unlock()
	i := Info{BlockSize: d.blockSize, ReadAheadKB: d.readAheadKB, NrRequests: d.nrRequests}
	if b := d.bound; b != nil {
		i.Bound = true
		i.ReadOnly = b.flags&loFlagsReadOnly != 0
		i.Autoclear = b.flags&loFlagsAutoclear != 0
		i.PartScan = b.flags&loFlagsPartscan != 0
		i.DirectIO = b.flags&loFlagsDirectIO != 0
		i.BackingFile, i.Offset, i.SizeLimit, i.SizeBytes, i.BlockSize = b.path, b.offset, b.sizeLimit, b.size, b.blockSize
	}
	return i
}

// SetReadAheadKB sets queue/read_ahead_kb; the value only has to read back.
func (d *Device) SetReadAheadKB(v int) {
	d.mu.Lock()
	d.readAheadKB = v
	d.mu.Unlock()
}

// SetNrRequests sets queue/nr_requests.
func (d *Device) SetNrRequests(v int) {
	d.mu.Lock()
	d.nrRequests = v
	d.mu.Unlock()
}

// Exists returns whether d has not been removed.
func (d *Device) Exists() bool { return d.reg.get(d.idx) == d }

// blockDevice implements vfs.Device for the block major 7: it resolves the
// minor to the current loop device of that index.
//
// +stateify savable
type blockDevice struct {
	reg *registry
	idx uint32
}

// Open implements vfs.Device.Open.
func (bd *blockDevice) Open(ctx context.Context, mnt *vfs.Mount, vfsd *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	d, err := bd.reg.getOrProbe(ctx, bd.idx)
	if err != nil {
		return nil, err
	}
	return d.open(ctx, mnt, vfsd, opts)
}

// hold takes an opener reference.
func (d *Device) hold() {
	d.mu.Lock()
	d.openers++
	d.mu.Unlock()
}

// drop releases an opener reference. The last one unbinds an autoclear device.
func (d *Device) drop(ctx context.Context) {
	d.mu.Lock()
	d.openers--
	var old *binding
	if d.openers == 0 && d.bound != nil && d.bound.flags&loFlagsAutoclear != 0 {
		old = d.unbindLocked()
	}
	d.mu.Unlock()
	if old != nil {
		old.file.DecRef(ctx)
		d.unbound(ctx)
	}
}

// unbindLocked unbinds d and returns the old binding, whose file the caller
// has to DecRef without holding d.mu.
func (d *Device) unbindLocked() *binding {
	old := d.bound
	d.bound = nil
	d.blockSize = 512
	return old
}

// readAt reads from the backing file; it implements the device's data path.
func (b *binding) readAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, linuxerr.EINVAL
	}
	if uint64(off) >= b.size {
		return 0, io.EOF
	}
	short := false
	if uint64(len(p)) > b.size-uint64(off) {
		p = p[:b.size-uint64(off)]
		short = true
	}
	done := 0
	for done < len(p) {
		n, err := b.file.PRead(b.kctx, usermem.BytesIOSequence(p[done:]), int64(b.offset)+off+int64(done), vfs.ReadOptions{})
		done += int(n)
		if err != nil && !(err == io.EOF) {
			return done, err
		}
		if n == 0 {
			break // the backing file is shorter than it was
		}
	}
	if done < len(p) || short {
		return done, io.EOF
	}
	return done, nil
}

func (b *binding) String() string { return fmt.Sprintf("%s@%d+%d", b.path, b.offset, b.size) }

// statOf converts the backing file's identity as LOOP_GET_STATUS64 reports
// it: lo_device and lo_rdevice are the encoded dev_t of the backing file's
// filesystem and, for block devices, of the file itself.
func statOf(st linux.Statx) loopStat {
	enc := func(major, minor uint32) uint64 {
		// huge_encode_dev(): new_encode_dev for dev_t up to 32 bits.
		return uint64((minor & 0xff) | (major << 8) | ((minor &^ 0xff) << 12))
	}
	return loopStat{
		dev:  enc(st.DevMajor, st.DevMinor),
		ino:  st.Ino,
		rdev: enc(st.RdevMajor, st.RdevMinor),
	}
}
