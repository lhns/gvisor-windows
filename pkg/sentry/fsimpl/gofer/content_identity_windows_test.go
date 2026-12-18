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

//go:build windows

package gofer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/gofer/winhost"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/overlay"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

// ADR 0066: the content identity of a host-folder file. Every path that writes into
// or removes from the page cache must change the generation, a second name of the
// file shares it, and a writable mapping turns it off.

func contentState(t *testing.T, m memmap.Mappable) (id, gen uint64, ok bool) {
	t.Helper()
	ci, isCI := m.(memmap.ContentIdentity)
	if !isCI {
		t.Fatalf("%T is not a memmap.ContentIdentity", m)
	}
	id, g := ci.ContentID()
	if id == 0 || g == nil {
		t.Fatalf("no content identity")
	}
	gen, ok = g()
	return id, gen, ok
}

func TestVFSContentIdentityGofer(t *testing.T) {
	// Exclusive: the guest's writes go through the page cache. In the default mode
	// (InteropModeShared) they go straight to the host file and leave the cached pages
	// as they are, which is no change of what the memo digests, and a host change does
	// not drop the cache (a watch that ends mid-test turns write-through into that mode).
	// NoWatch: a standard user's watch of the temp folder can end mid-test ("Access is
	// denied") and drop every cached dentry, a bump this test did not make (ci
	// 50212379533); the drops the test checks are made by hand below.
	e := newEnv(t, HostFolderOptions{Exclusive: true, NoWatch: true})
	const pages = 3
	e.write("/f", strings.Repeat("a", pages*hostarch.PageSize), 0o644)
	e.must("link", e.v.LinkAt(e.ctx, e.creds, e.pop("/f"), e.pop("/g")))
	open := func(path string, flags uint32, w bool) (*vfs.FileDescription, memmap.Mappable) {
		t.Helper()
		fd, err := e.v.OpenAt(e.ctx, e.creds, e.pop(path), &vfs.OpenOptions{Flags: flags})
		e.must("open "+path, err)
		perms := hostarch.Read
		if w {
			perms = hostarch.ReadWrite
		}
		opts := memmap.MMapOpts{Length: pages * hostarch.PageSize, Perms: perms, MaxPerms: hostarch.AnyAccess}
		e.must("ConfigureMMap", fd.ConfigureMMap(e.ctx, &opts))
		if opts.MappingIdentity != nil {
			opts.MappingIdentity.DecRef(e.ctx)
		}
		return fd, opts.Mappable
	}
	fd, m := open("/f", linux.O_RDWR, true)
	defer fd.DecRef(e.ctx)
	fd2, m2 := open("/g", linux.O_RDONLY, false)
	defer fd2.DecRef(e.ctx)
	d := fd.Impl().(*regularFileFD).dentry()
	mr := memmap.MappableRange{Start: 0, End: pages * hostarch.PageSize}

	id, last, ok := contentState(t, m)
	if !ok {
		t.Fatalf("a fresh file's generation is not ok")
	}
	if id2, g2, _ := contentState(t, m2); id2 != id || g2 != last {
		t.Errorf("the second name has identity (%d, %d), want (%d, %d)", id2, g2, id, last)
	}
	changed := func(what string, want bool) {
		t.Helper()
		_, g, ok := contentState(t, m)
		if !ok {
			t.Errorf("%s: generation not ok", what)
		}
		if (g != last) != want {
			t.Errorf("%s: generation changed = %v, want %v", what, g != last, want)
		}
		if _, g2, _ := contentState(t, m2); g2 != g {
			t.Errorf("%s: the second name sees generation %d, want %d", what, g2, g)
		}
		last = g
	}

	// A fill of gaps does not change it.
	if _, err := m.Translate(e.ctx, mr, mr, hostarch.Read); err != nil {
		t.Fatalf("Translate: %v", err)
	}
	changed("Translate for read", false)

	_, err := fd.PWrite(e.ctx, usermem.BytesIOSequence([]byte("zz")), 1, vfs.WriteOptions{})
	e.must("PWrite", err)
	changed("a write into cached pages", true)

	if _, err := m.Translate(e.ctx, mr, mr, hostarch.ReadWrite); err != nil {
		t.Fatalf("Translate: %v", err)
	}
	changed("Translate for write", true)

	e.must("writeCache", fd.Impl().(*regularFileFD).writeCache(e.ctx, d, 0, usermem.BytesIOSequence([]byte("yy"))))
	changed("writeCache", true)

	e.must("truncate", e.v.SetStatAt(e.ctx, e.creds, e.pop("/f"), &vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: pages*hostarch.PageSize - 100},
	}))
	changed("a truncate", true)

	if _, err := m.Translate(e.ctx, mr, mr, hostarch.Read); err != nil {
		t.Fatalf("Translate: %v", err)
	}
	d.inode.Evict(e.ctx, pgalloc.EvictableRange{Start: mr.Start, End: mr.End})
	changed("Evict", true)

	if _, err := m.Translate(e.ctx, mr, mr, hostarch.Read); err != nil {
		t.Fatalf("Translate: %v", err)
	}
	e.must("InvalidateUnsavable", m.InvalidateUnsavable(e.ctx))
	changed("InvalidateUnsavable", true)

	if _, err := m.Translate(e.ctx, mr, mr, hostarch.Read); err != nil {
		t.Fatalf("Translate: %v", err)
	}
	hostFS(e).hostChange(e.ctx, winhost.Change{Overflow: true})
	changed("dropAllCaches", true)

	// A writable shared mapping: not ok while one exists (counted by calls, not
	// pages), and a new generation when the last goes.
	ar1 := hostarch.AddrRange{Start: 0x10000, End: 0x10000 + pages*hostarch.PageSize}
	ar2 := hostarch.AddrRange{Start: 0x20000, End: 0x20000 + hostarch.PageSize}
	before := last
	e.must("AddMapping 1", m.AddMapping(e.ctx, nopSpace{}, ar1, 0, true))
	e.must("AddMapping 2", m.AddMapping(e.ctx, nopSpace{}, ar2, 0, true))
	if _, _, ok := contentState(t, m2); ok {
		t.Errorf("a writable mapping exists and the generation is ok")
	}
	m.RemoveMapping(e.ctx, nopSpace{}, ar1, 0, true)
	if _, _, ok := contentState(t, m); ok {
		t.Errorf("one of two writable mappings is left and the generation is ok")
	}
	m.RemoveMapping(e.ctx, nopSpace{}, ar2, 0, true)
	if _, g, ok := contentState(t, m); !ok || g == before {
		t.Errorf("after the last writable mapping: ok %v, generation %d (before %d), want ok and a new one", ok, g, before)
	}
	// A read-only mapping changes nothing.
	_, before, _ = contentState(t, m)
	e.must("AddMapping ro", m.AddMapping(e.ctx, nopSpace{}, ar2, 0, false))
	m.RemoveMapping(e.ctx, nopSpace{}, ar2, 0, false)
	if _, g, ok := contentState(t, m); !ok || g != before {
		t.Errorf("a read-only mapping: ok %v, generation %d, want ok and %d", ok, g, before)
	}
}

// The overlay maps through its own dentry: it reports the wrapped file's identity,
// and a dentry copied up while mapped reports none from then on.
func TestVFSContentIdentityOverlayCopyUp(t *testing.T) {
	e := newEnv(t, HostFolderOptions{Exclusive: true, NoWatch: true}) // (the default shared mode turns the identity off; no watch to end mid-test)
	e.v.MustRegisterFilesystemType(overlay.Name, &overlay.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{})
	for _, d := range []string{"/lower", "/upper"} {
		e.must("mkdir "+d, e.v.MkdirAt(e.ctx, e.creds, e.pop(d), &vfs.MkdirOptions{Mode: 0o755}))
	}
	e.write("/lower/f", strings.Repeat("0123456789abcdef", hostarch.PageSize/16), 0o644)
	layer := func(p string) vfs.VirtualDentry {
		vd, err := e.v.GetDentryAt(e.ctx, e.creds, e.pop(p), &vfs.GetDentryOptions{})
		e.must("layer "+p, err)
		return vd
	}
	lower, upper := layer("/lower"), layer("/upper")
	defer lower.DecRef(e.ctx)
	defer upper.DecRef(e.ctx)
	mns, err := e.v.NewMountNamespace(e.ctx, e.creds, "", overlay.Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalMount: true,
			InternalData:  overlay.FilesystemOptions{UpperRoot: upper, LowerRoots: []vfs.VirtualDentry{lower}},
		},
	}, nil)
	e.must("overlay", err)
	defer mns.DecRef(e.ctx)
	root := mns.Root(e.ctx)
	defer root.DecRef(e.ctx)
	op := func(p string) *vfs.PathOperation {
		return &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(p)}
	}

	fd, err := e.v.OpenAt(e.ctx, e.creds, op("/f"), &vfs.OpenOptions{Flags: linux.O_RDONLY})
	e.must("open", err)
	defer fd.DecRef(e.ctx)
	opts := memmap.MMapOpts{Length: hostarch.PageSize, Private: true, Perms: hostarch.Read, MaxPerms: hostarch.AnyAccess}
	e.must("ConfigureMMap", fd.ConfigureMMap(e.ctx, &opts))
	if opts.MappingIdentity != nil {
		defer opts.MappingIdentity.DecRef(e.ctx)
	}
	m := opts.Mappable
	ar := hostarch.AddrRange{Start: 0x10000, End: 0x10000 + hostarch.PageSize}
	e.must("AddMapping", m.AddMapping(e.ctx, nopSpace{}, ar, 0, false))
	defer m.RemoveMapping(e.ctx, nopSpace{}, ar, 0, false)

	ci, ok := m.(memmap.ContentIdentity)
	if !ok {
		t.Fatalf("the overlay dentry (%T) is not a ContentIdentity", m)
	}
	id, gen := ci.ContentID()
	if id == 0 {
		t.Fatalf("the overlay reports no identity for a file of a host folder")
	}
	if _, ok := gen(); !ok {
		t.Fatalf("generation not ok before the copy-up")
	}
	e.must("backup link (copy-up)", e.v.LinkAt(e.ctx, e.creds, op("/f"), op("/f.bak")))
	if _, ok := gen(); ok {
		t.Errorf("generation of the lower file's identity is still ok after the copy-up")
	}
	if id2, _ := ci.ContentID(); id2 != 0 {
		t.Errorf("after a copy-up while mapped the identity is %d, want none", id2)
	}
}

// mapOf opens path and returns the Mappable of its first page.
func mapOf(t *testing.T, e *env, path string) memmap.Mappable {
	t.Helper()
	fd, err := e.v.OpenAt(e.ctx, e.creds, e.pop(path), &vfs.OpenOptions{Flags: linux.O_RDONLY})
	e.must("open "+path, err)
	t.Cleanup(func() { fd.DecRef(e.ctx) })
	opts := memmap.MMapOpts{Length: hostarch.PageSize, Private: true, Perms: hostarch.Read, MaxPerms: hostarch.AnyAccess}
	e.must("ConfigureMMap", fd.ConfigureMMap(e.ctx, &opts))
	if opts.MappingIdentity != nil {
		opts.MappingIdentity.DecRef(e.ctx)
	}
	return opts.Mappable
}

// In InteropModeShared (the default of a host folder) the host file may change under
// the cached pages without a bump: the identity is never ok, before or after a
// change made from outside the Sentry at the same size.
func TestVFSContentIdentityShared(t *testing.T) {
	e := newEnv(t, HostFolderOptions{})
	e.write("/f", strings.Repeat("a", hostarch.PageSize), 0o644)
	m := mapOf(t, e, "/f")
	mr := memmap.MappableRange{Start: 0, End: hostarch.PageSize}
	if _, err := m.Translate(e.ctx, mr, mr, hostarch.Read); err != nil {
		t.Fatalf("Translate: %v", err)
	}
	if _, _, ok := contentState(t, m); ok {
		t.Errorf("shared interop: generation ok")
	}
	if err := os.WriteFile(filepath.Join(e.dir, "f"), []byte(strings.Repeat("b", hostarch.PageSize)), 0o666); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := contentState(t, m); ok {
		t.Errorf("shared interop, after a change from outside: generation ok")
	}
}

// A watched mount turns shared when its watch ends: a generation reader handed out
// before is refused after.
func TestVFSContentIdentityWatchEnd(t *testing.T) {
	testNoWatcher = true // (no real watch: the end is made below)
	defer func() { testNoWatcher = false }()
	e := newEnv(t, HostFolderOptions{Watched: true})
	e.write("/f", strings.Repeat("a", hostarch.PageSize), 0o644)
	m := mapOf(t, e, "/f")
	_, gen := m.(memmap.ContentIdentity).ContentID()
	if _, ok := gen(); !ok {
		t.Fatalf("write-through mount: generation not ok")
	}
	hostFS(e).watchEnded(e.ctx)
	if _, ok := gen(); ok {
		t.Errorf("a generation reader from before the watch ended is still ok")
	}
}
