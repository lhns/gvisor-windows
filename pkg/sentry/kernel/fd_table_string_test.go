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

package kernel

import (
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// FDTable.String (logged by Task.DebugDumpState on every user fault under
// --debug) holds a reference on each file while it formats the table. If
// another thread closes an fd meanwhile, String drops the last reference and
// runs Release. These tests split String at that point (debugFiles, then
// stringFiles) to close the fd in between.
//
// Socket Release needs the caller's task or kernel: netlink sockets call
// kernel.TaskFromContext(ctx).Kernel(), netstack and unix sockets
// KernelFromContext(ctx). With context.Background it panicked, fmt swallowed
// the panic, and the references String held on the table's other files
// leaked (a killed system_server's binder fd stayed open, so servicemanager
// never got its death notifications).

// stringTestFD is a FileDescriptionImpl whose Release calls release.
type stringTestFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	release func(ctx context.Context)
}

// Release implements FileDescriptionImpl.Release.
func (fd *stringTestFD) Release(ctx context.Context) {
	if fd.release != nil {
		fd.release(ctx)
	}
}

func newStringTestFD(ctx context.Context, vfsObj *vfs.VirtualFilesystem, release func(context.Context)) *vfs.FileDescription {
	vd := vfsObj.NewAnonVirtualDentry("stringTestFD")
	defer vd.DecRef(ctx)
	fd := &stringTestFD{release: release}
	fd.vfsfd.Init(fd, 0 /* flags */, auth.CredentialsFromContext(ctx), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{})
	return &fd.vfsfd
}

func newStringTestTable(t *testing.T) (context.Context, *vfs.VirtualFilesystem, *FDTable) {
	ctx := context.Background()
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VFS init: %v", err)
	}
	f := new(FDTable)
	f.k = &Kernel{}
	f.k.MaxFDLimit.Store(MaxFdLimit)
	f.init()
	return ctx, vfsObj, f
}

// installAndDrop installs file at the lowest fd and drops the caller's
// reference: the table holds the only one.
func installAndDrop(ctx context.Context, t *testing.T, f *FDTable, file *vfs.FileDescription) int32 {
	fds, err := f.NewFDs(ctx, 0, []*vfs.FileDescription{file}, FDFlags{})
	if err != nil {
		t.Fatalf("NewFDs: %v", err)
	}
	file.DecRef(ctx)
	return fds[0]
}

// closeWhileFormatting snapshots f like DebugString(ctx), closes fd as
// another thread would, then formats and releases the snapshot. It reports a
// panic of stringFiles.
func closeWhileFormatting(ctx context.Context, f *FDTable, fd int32) (panicked any) {
	files := f.debugFiles(ctx)
	if file := f.Remove(ctx, fd); file != nil {
		file.DecRef(ctx)
	}
	defer func() { panicked = recover() }()
	f.stringFiles(ctx, files)
	return nil
}

type stringTestKey struct{}

// TestFDTableStringReleasesWithCallerContext: DebugString releases a file
// closed meanwhile with the caller's context (Task.DebugDumpState passes the
// task, which netlink socket Release needs).
func TestFDTableStringReleasesWithCallerContext(t *testing.T) {
	ctx, vfsObj, f := newStringTestTable(t)
	released := false
	sock := newStringTestFD(ctx, vfsObj, func(ctx context.Context) {
		if ctx.Value(stringTestKey{}) == nil {
			panic("Release without the caller's context")
		}
		released = true
	})
	sockFD := installAndDrop(ctx, t, f, sock)
	other := newStringTestFD(ctx, vfsObj, nil)
	installAndDrop(ctx, t, f, other)

	if r := closeWhileFormatting(context.WithValue(ctx, stringTestKey{}, true), f, sockFD); r != nil {
		t.Errorf("DebugString panicked: %v", r)
	}
	if !released {
		t.Errorf("closed file not released by DebugString")
	}
	if got := other.ReadRefs(); got != 1 {
		t.Errorf("other file has %d references after DebugString, want 1 (the table's)", got)
	}
}

// TestFDTableStringContextHasKernel: String (no caller context) releases with
// a context that has the kernel, as netstack and unix socket Release need.
func TestFDTableStringContextHasKernel(t *testing.T) {
	ctx, vfsObj, f := newStringTestTable(t)
	released := false
	sock := newStringTestFD(ctx, vfsObj, func(ctx context.Context) {
		if KernelFromContext(ctx) == nil {
			panic("Release without a kernel in its context")
		}
		released = true
	})
	sockFD := installAndDrop(ctx, t, f, sock)

	if r := closeWhileFormatting(f.debugContext(), f, sockFD); r != nil {
		t.Errorf("String panicked: %v", r)
	}
	if !released {
		t.Errorf("closed file not released by String")
	}
}

// TestFDTableStringReleasePanicNoLeak: even if a Release that String runs
// panics, String drops its references on all the other files.
func TestFDTableStringReleasePanicNoLeak(t *testing.T) {
	ctx, vfsObj, f := newStringTestTable(t)
	bad := newStringTestFD(ctx, vfsObj, func(context.Context) { panic("Release failed") })
	badFD := installAndDrop(ctx, t, f, bad)
	var others []*vfs.FileDescription
	for i := 0; i < 32; i++ {
		o := newStringTestFD(ctx, vfsObj, nil)
		installAndDrop(ctx, t, f, o)
		others = append(others, o)
	}

	if r := closeWhileFormatting(ctx, f, badFD); r == nil {
		t.Errorf("the failing Release's panic was lost")
	}
	for i, o := range others {
		if got := o.ReadRefs(); got != 1 {
			t.Errorf("file %d has %d references after String, want 1 (the table's)", i, got)
		}
	}
}
