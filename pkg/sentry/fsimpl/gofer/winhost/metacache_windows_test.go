//go:build windows

package winhost

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// After a create, a chown or chmod to what the file has opens nothing, a
// chmod that changes the mode opens the file and its stream once each, and a
// write opens the file once (its state is recorded through the writer's
// handle).
func TestOpensAfterCreate(t *testing.T) {
	fs, _ := newFS(t, Options{})
	if err := fs.Watch(func(Change) {}); err != nil {
		t.Fatal(err)
	}
	CountOpens(true)
	defer CountOpens(false)
	ttl := metaTTL
	metaTTL = time.Minute // (exact counts: a stalled runner must not expire the entry)
	defer func() { metaTTL = ttl }()
	a := mustCreate(t, fs, fs.Root(), "f", Spec{Mode: 0o644})
	step := func(what string, want OpenCounts, fn func() error) {
		t.Helper()
		before := Opens()
		if err := fn(); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		got := Opens().Sub(before)
		got.Watch, got.NotFound = 0, 0
		if got != want {
			t.Errorf("%s: opens %+v, want %+v", what, got, want)
		}
	}
	step("write", OpenCounts{ByID: 1}, func() error { _, err := fs.WriteAt(a.ID, []byte("data"), 0); return err })
	step("chown to the owner", OpenCounts{}, func() error { return fs.SetAttr(a.ID, SetAttr{HasUID: true, HasGID: true}) })
	step("chmod to the mode", OpenCounts{}, func() error { return fs.SetAttr(a.ID, SetAttr{HasMode: true, Mode: 0o644}) })
	step("chmod 0755", OpenCounts{ByID: 1, Stream: 1}, func() error { return fs.SetAttr(a.ID, SetAttr{HasMode: true, Mode: 0o755}) })
	step("chmod 0755 again", OpenCounts{}, func() error { return fs.SetAttr(a.ID, SetAttr{HasMode: true, Mode: 0o755}) })
	step("utimensat", OpenCounts{ByID: 1}, func() error { return fs.SetAttr(a.ID, SetAttr{HasMtime: true, Mtime: 1e18}) })
	step("stat", OpenCounts{ByID: 1}, func() error { _, err := fs.Stat(a.ID); return err })
	fs.forgetMeta(a.ID)
	st, err := fs.Stat(a.ID)
	if err != nil || st.Mode != SIFREG|0o755 || st.Size != 4 || st.Mtime != 1e18 {
		t.Errorf("stat once forgotten: mode %#o size %d mtime %d, %v", st.Mode, st.Size, st.Mtime, err)
	}
}

// The state a guest write leaves a file in, recorded through the writer's
// handle before it is closed, is the state after the close: NTFS does not
// stamp the time again when it was set through the handle.
func TestOwnWriteTimeKept(t *testing.T) {
	fs, dir := newFS(t, Options{})
	if err := fs.Watch(func(Change) {}); err != nil {
		t.Fatal(err)
	}
	a := mustCreate(t, fs, fs.Root(), "f", Spec{Mode: 0o644})
	time.Sleep(30 * time.Millisecond)
	start := time.Now()
	if _, err := fs.WriteAt(a.ID, make([]byte, 100<<10), 0); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	fi, err := os.Stat(filepath.Join(dir, "f"))
	if err != nil {
		t.Fatal(err)
	}
	mt := fi.ModTime()
	if mt.Before(start.Add(-time.Millisecond)) {
		t.Errorf("mtime %v is before the write (%v)", mt, start)
	}
	cur := sig{mtime: unixNsToFt(mt.UnixNano()), size: fi.Size()}
	if !fs.isSelfSig(a.ID, cur) {
		fs.shadow.own.mu.Lock()
		rec := fs.shadow.own.sigs[a.ID]
		fs.shadow.own.mu.Unlock()
		t.Errorf("state after the close %+v, recorded %+v", cur, rec)
	}
}
