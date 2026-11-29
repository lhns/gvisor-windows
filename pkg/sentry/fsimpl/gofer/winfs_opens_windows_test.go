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

// An unpack on a watched mount (the engine's store) as c/storage does it: many
// files per directory, each created, written, chowned, chmodded and given its
// times, then the layer directory renamed into place. The host opens of each
// guest operation are counted and bounded (docs/results/2u-host-opens.md).
func TestVFSHostOpensPerOp(t *testing.T) {
	e := newEnv(t, HostFolderOptions{Watched: true})
	winhost.CountOpens(true)
	defer winhost.CountOpens(false)
	const dirs, perDir = 5, 20
	chunk := make([]byte, 32<<10)
	type row struct {
		op    string
		max   float64 // opens per call allowed (on average)
		calls int
		sum   winhost.OpenCounts
		took  time.Duration
	}
	var rows []*row
	rowOf := map[string]*row{}
	do := func(op string, max float64, fn func() error) {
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
		r.calls++
		r.sum = addCounts(r.sum, winhost.Opens().Sub(before))
		if err != nil {
			t.Fatalf("%s: %v", op, err)
		}
	}
	setStat := func(path string, st linux.Statx) func() error {
		return func() error { return e.v.SetStatAt(e.ctx, e.creds, e.pop(path), &vfs.SetStatOptions{Stat: st}) }
	}
	write := func(fd *vfs.FileDescription) func() error {
		return func() error {
			_, err := fd.Write(e.ctx, usermem.BytesIOSequence(chunk), vfs.WriteOptions{})
			return err
		}
	}
	do("mkdir layer (0700)", 3, func() error { return e.v.MkdirAt(e.ctx, e.creds, e.pop("/tmp-layer"), &vfs.MkdirOptions{Mode: 0o700}) })
	for d := 0; d < dirs; d++ {
		dir := fmt.Sprintf("/tmp-layer/d%02d", d)
		do("mkdir", 2, func() error { return e.v.MkdirAt(e.ctx, e.creds, e.pop(dir), &vfs.MkdirOptions{Mode: 0o755}) })
		for f := 0; f < perDir; f++ {
			p := fmt.Sprintf("%s/f%02d", dir, f)
			do("lstat (missing)", 1.2, func() error {
				if _, err := e.stat(p); !linuxerr.Equals(linuxerr.ENOENT, err) {
					return fmt.Errorf("want ENOENT, got %v", err)
				}
				return nil
			})
			var fd *vfs.FileDescription
			do("create 0644", 1.3, func() error {
				var err error
				fd, err = e.v.OpenAt(e.ctx, e.creds, e.pop(p), &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_EXCL | linux.O_WRONLY | linux.O_TRUNC, Mode: 0o644})
				return err
			})
			do("write 32 KiB", 1.2, write(fd))
			do("write 32 KiB", 1.2, write(fd))
			do("close", 0.2, func() error { fd.DecRef(e.ctx); return nil })
			do("lchown 0:0 (no change)", 0.2, setStat(p, linux.Statx{Mask: linux.STATX_UID | linux.STATX_GID}))
			mode := uint16(0o644)
			if f%4 == 0 {
				mode = 0o755 // some executables
			}
			do(fmt.Sprintf("chmod %#o", mode), map[uint16]float64{0o644: 0.2, 0o755: 2.2}[mode], setStat(p, linux.Statx{Mask: linux.STATX_MODE, Mode: mode}))
			do("utimensat", 1.2, setStat(p, linux.Statx{Mask: linux.STATX_ATIME | linux.STATX_MTIME,
				Atime: linux.StatxTimestamp{Sec: 1e9}, Mtime: linux.StatxTimestamp{Sec: 1e9}}))
			do("stat", 0.2, func() error { _, err := e.stat(p); return err })
		}
	}
	do("rename layer dir", 6, func() error {
		return e.v.RenameAt(e.ctx, e.creds, e.pop("/tmp-layer"), e.pop("/diff"), &vfs.RenameOptions{})
	})
	// c/storage rewrites layers.json by writing a temporary file and renaming
	// it over the old one.
	e.write("/layers.json", "[]", 0o600)
	for i := 0; i < 5; i++ {
		e.write("/layers.json.tmp", "[{}]", 0o600)
		do("rename over a file", 8, func() error {
			return e.v.RenameAt(e.ctx, e.creds, e.pop("/layers.json.tmp"), e.pop("/layers.json"), &vfs.RenameOptions{})
		})
	}
	if got, err := e.read("/layers.json"); err != nil || got != "[{}]" {
		t.Errorf("layers.json after the renames: %q, %v", got, err)
	}
	var perFile winhost.OpenCounts
	for _, r := range rows {
		if r.calls >= dirs*perDir/4 && r.op != "rename over a file" {
			perFile = addCounts(perFile, r.sum)
		}
	}
	files := float64(dirs * perDir)
	t.Logf("per file: %.2f opens (watch: %.2f more, on its own goroutine)", float64(perFile.Total())/files, float64(perFile.Watch)/files)
	if per := float64(perFile.Total()) / files; per > 6 {
		t.Errorf("%.2f host opens per unpacked file, want at most 6", per)
	}
	for _, r := range rows {
		c := r.sum
		per := float64(c.Total()) / float64(r.calls)
		t.Logf("%-24s %5.2f opens/call (by ID %d, child %d, stream %d, path %d; not found %d; watch %d; %d calls) %v/call",
			r.op, per, c.ByID, c.Child, c.Stream, c.Path, c.NotFound, c.Watch, r.calls, (r.took / time.Duration(r.calls)).Round(time.Microsecond))
		if per > r.max {
			t.Errorf("%s: %.2f host opens per call, want at most %v", r.op, per, r.max)
		}
	}
}

func addCounts(a, b winhost.OpenCounts) winhost.OpenCounts {
	return winhost.OpenCounts{ByID: a.ByID + b.ByID, Child: a.Child + b.Child, Stream: a.Stream + b.Stream, Path: a.Path + b.Path, NotFound: a.NotFound + b.NotFound, Watch: a.Watch + b.Watch}
}
