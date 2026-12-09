// gvisor-windows: dpkg replacing a library that a process has mapped, on an
// overlay whose layers are host folders (podman build and run on Windows;
// podman-portable node engine-dpkg-inuse-lib).

//go:build windows

package gofer

import (
	"bytes"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/overlay"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// nopSpace is a MappingSpace that only takes invalidations.
type nopSpace struct{}

func (nopSpace) Invalidate(hostarch.AddrRange, memmap.InvalidateOpts) {}

// The lower layer's file is mapped, then dpkg's sequence runs: a backup hard
// link (the copy-up of the mapped file, whose mappings move to the upper file),
// the new version renamed over the name, the backup unlinked. Every page of the
// mapping must still read the old bytes. Before the fix the copy-up opened the
// upper file write-only and the first page fault after it read through a
// missing handle (a nil lisafs FD: the Sentry panicked).
func TestVFSOverlayCopyUpOfMappedFile(t *testing.T) {
	e := newEnv(t, HostFolderOptions{})
	e.v.MustRegisterFilesystemType(overlay.Name, &overlay.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{})
	const pages = 4
	old := bytes.Repeat([]byte("0123456789abcdef"), pages*hostarch.PageSize/16)
	for _, d := range []string{"/lower", "/upper", "/lower/lib"} {
		e.must("mkdir "+d, e.v.MkdirAt(e.ctx, e.creds, e.pop(d), &vfs.MkdirOptions{Mode: 0o755}))
	}
	e.write("/lower/lib/liblzma.so.5", string(old), 0o644)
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
	const lib = "/lib/liblzma.so.5"

	fd, err := e.v.OpenAt(e.ctx, e.creds, op(lib), &vfs.OpenOptions{Flags: linux.O_RDONLY})
	e.must("open", err)
	opts := memmap.MMapOpts{Length: pages * hostarch.PageSize, Private: true, Perms: hostarch.Read, MaxPerms: hostarch.AnyAccess}
	e.must("ConfigureMMap", fd.ConfigureMMap(e.ctx, &opts))
	fd.DecRef(e.ctx) // ld.so closes the file once it is mapped
	if opts.MappingIdentity != nil {
		defer opts.MappingIdentity.DecRef(e.ctx)
	}
	m := opts.Mappable
	ar := hostarch.AddrRange{Start: 0x10000, End: 0x10000 + pages*hostarch.PageSize}
	e.must("AddMapping", m.AddMapping(e.ctx, nopSpace{}, ar, 0, false))
	defer m.RemoveMapping(e.ctx, nopSpace{}, ar, 0, false)
	// page reads page i of the mapping, as a page fault does.
	page := func(when string, i uint64) {
		t.Helper()
		mr := memmap.MappableRange{Start: i * hostarch.PageSize, End: (i + 1) * hostarch.PageSize}
		ts, err := m.Translate(e.ctx, mr, mr, hostarch.Read)
		if err != nil || len(ts) == 0 {
			t.Fatalf("%s: page %d: Translate: %v (%d translations)", when, i, err, len(ts))
		}
		bs, err := ts[0].File.MapInternal(ts[0].FileRange(), hostarch.Read)
		e.must("MapInternal", err)
		got := make([]byte, hostarch.PageSize)
		if _, err := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(got)), bs); err != nil {
			t.Fatalf("%s: page %d: copy: %v", when, i, err)
		}
		if !bytes.Equal(got, old[mr.Start:mr.End]) {
			t.Errorf("%s: page %d does not hold the old bytes", when, i)
		}
	}
	page("before the copy-up", 0)

	e.must("backup link (copy-up)", e.v.LinkAt(e.ctx, e.creds, op(lib), op(lib+".dpkg-tmp")))
	page("after the copy-up", 1)
	nfd, err := e.v.OpenAt(e.ctx, e.creds, op(lib+".dpkg-new"), &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_WRONLY | linux.O_EXCL, Mode: 0o644})
	e.must("create new version", err)
	nfd.DecRef(e.ctx)
	e.must("rename over", e.v.RenameAt(e.ctx, e.creds, op(lib+".dpkg-new"), op(lib), &vfs.RenameOptions{}))
	page("after the rename over", 2)
	e.must("unlink backup", e.v.UnlinkAt(e.ctx, e.creds, op(lib+".dpkg-tmp")))
	page("after the backup's unlink", 3)
	page("after the backup's unlink", 0)
}

// dpkg restores a backup link by renaming it over the name it was linked
// from: rename(2) between two links of one file does nothing and both names
// stay. Before the fix the guest's cache dropped the old name while the host
// kept it, so removing the directory failed with "directory not empty" (the
// wedged store of podman-portable node engine-win-store-stale-tempdir).
func TestVFSRenameBetweenHardLinks(t *testing.T) {
	// Watched, as the engine's store: the guest trusts its cached names.
	e := newEnv(t, HostFolderOptions{Watched: true})
	e.must("mkdir", e.v.MkdirAt(e.ctx, e.creds, e.pop("/d"), &vfs.MkdirOptions{Mode: 0o755}))
	e.write("/d/f", "data", 0o644)
	e.must("link", e.v.LinkAt(e.ctx, e.creds, e.pop("/d/f"), e.pop("/d/f.dpkg-tmp")))
	e.must("rename", e.v.RenameAt(e.ctx, e.creds, e.pop("/d/f.dpkg-tmp"), e.pop("/d/f"), &vfs.RenameOptions{}))
	if got := e.list("/d"); len(got) != 2 {
		t.Errorf("names after the rename: %v, want f and f.dpkg-tmp", got)
	}
	if _, err := e.stat("/d/f.dpkg-tmp"); err != nil {
		t.Errorf("stat of the backup link after the rename: %v", err)
	}
	for _, n := range e.list("/d") {
		e.must("unlink "+n, e.v.UnlinkAt(e.ctx, e.creds, e.pop("/d/"+n)))
	}
	e.must("rmdir", e.v.RmdirAt(e.ctx, e.creds, e.pop("/d")))
}
