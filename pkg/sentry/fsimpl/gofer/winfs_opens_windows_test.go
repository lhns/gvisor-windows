// gvisor-windows: host opens per guest operation of an unpack.

//go:build windows

package gofer

import (
	"fmt"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/gofer/winhost"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

// An unpack on a watched mount (the engine's store) as c/storage does it,
// file by file: the host opens of each guest operation are counted and
// compared with what the operation needs (docs/results/2u-host-opens.md).
func TestVFSHostOpensPerOp(t *testing.T) {
	e := newEnv(t, HostFolderOptions{Watched: true})
	winhost.CountOpens(true)
	defer winhost.CountOpens(false)
	const files = 20
	chunk := make([]byte, 32<<10)
	type row struct {
		op   string
		max  uint64 // opens per call allowed
		sum  winhost.OpenCounts
		took time.Duration
	}
	var rows []*row
	rowOf := map[string]*row{}
	do := func(op string, max uint64, fn func() error) {
		t.Helper()
		r := rowOf[op]
		if r == nil {
			r = &row{op: op, max: max}
			rowOf[op] = r
			rows = append(rows, r)
		}
		before, start := winhost.Opens(), time.Now()
		err := fn()
		r.took += time.Since(start)
		r.sum = addCounts(r.sum, winhost.Opens().Sub(before))
		if err != nil {
			t.Fatalf("%s: %v", op, err)
		}
	}
	setStat := func(path string, st linux.Statx) func() error {
		return func() error { return e.v.SetStatAt(e.ctx, e.creds, e.pop(path), &vfs.SetStatOptions{Stat: st}) }
	}
	do("mkdir layer", 3, func() error { return e.v.MkdirAt(e.ctx, e.creds, e.pop("/tmp-layer"), &vfs.MkdirOptions{Mode: 0o700}) })
	for i := 0; i < files; i++ {
		dir := fmt.Sprintf("/tmp-layer/d%02d", i)
		p := dir + "/f"
		do("lstat (missing)", 0, func() error {
			if _, err := e.stat(p); !linuxerr.Equals(linuxerr.ENOENT, err) {
				return fmt.Errorf("want ENOENT, got %v", err)
			}
			return nil
		})
		do("mkdir", 3, func() error { return e.v.MkdirAt(e.ctx, e.creds, e.pop(dir), &vfs.MkdirOptions{Mode: 0o755}) })
		var fd *vfs.FileDescription
		do("create 0644", 3, func() error {
			var err error
			fd, err = e.v.OpenAt(e.ctx, e.creds, e.pop(p), &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_EXCL | linux.O_WRONLY | linux.O_TRUNC, Mode: 0o644})
			return err
		})
		do("write 32 KiB", 1, func() error {
			_, err := fd.Write(e.ctx, usermem.BytesIOSequence(chunk), vfs.WriteOptions{})
			return err
		})
		do("write 32 KiB", 1, func() error {
			_, err := fd.Write(e.ctx, usermem.BytesIOSequence(chunk), vfs.WriteOptions{})
			return err
		})
		do("close", 1, func() error { fd.DecRef(e.ctx); return nil })
		do("lchown 0:0 (no change)", 1, setStat(p, linux.Statx{Mask: linux.STATX_UID | linux.STATX_GID}))
		do("chmod 0644 (no change)", 1, setStat(p, linux.Statx{Mask: linux.STATX_MODE, Mode: 0o644}))
		do("chmod 0755", 3, setStat(p, linux.Statx{Mask: linux.STATX_MODE, Mode: 0o755}))
		do("utimensat", 1, setStat(p, linux.Statx{Mask: linux.STATX_ATIME | linux.STATX_MTIME,
			Atime: linux.StatxTimestamp{Sec: 1e9}, Mtime: linux.StatxTimestamp{Sec: 1e9}}))
		do("stat", 0, func() error { _, err := e.stat(p); return err })
		do("rename file", 6, func() error {
			return e.v.RenameAt(e.ctx, e.creds, e.pop(p), e.pop(dir+"/g"), &vfs.RenameOptions{})
		})
	}
	do("rename layer dir", 6, func() error {
		return e.v.RenameAt(e.ctx, e.creds, e.pop("/tmp-layer"), e.pop("/diff"), &vfs.RenameOptions{})
	})
	for _, r := range rows {
		n := uint64(files)
		if r.op == "mkdir layer" || r.op == "rename layer dir" {
			n = 1
		} else if r.op == "write 32 KiB" {
			n = 2 * files
		}
		c := r.sum
		per := float64(c.Total()) / float64(n)
		t.Logf("%-24s %5.2f opens/call (by ID %d, child %d, stream %d, path %d; not found %d) %v/call",
			r.op, per, c.ByID, c.Child, c.Stream, c.Path, c.NotFound, (r.took / time.Duration(n)).Round(time.Microsecond))
		if per > float64(r.max) {
			t.Errorf("%s: %.2f host opens per call, want at most %d", r.op, per, r.max)
		}
	}
}

func addCounts(a, b winhost.OpenCounts) winhost.OpenCounts {
	return winhost.OpenCounts{ByID: a.ByID + b.ByID, Child: a.Child + b.Child, Stream: a.Stream + b.Stream, Path: a.Path + b.Path, NotFound: a.NotFound + b.NotFound}
}
