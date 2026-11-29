//go:build windows

package winhost

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The operations right after a create use the create's handle and the
// stream it wrote: no opens.
func TestHeldHandleServesFollowUps(t *testing.T) {
	fs, _ := newFS(t, Options{})
	CountOpens(true)
	defer CountOpens(false)
	a := mustCreate(t, fs, fs.Root(), "f", Spec{Mode: 0o644})
	before := Opens()
	if _, err := fs.WriteAt(a.ID, []byte("data"), 0); err != nil {
		t.Fatal(err)
	}
	for _, s := range []SetAttr{{HasUID: true, HasGID: true}, {HasMode: true, Mode: 0o644}, {HasMtime: true, Mtime: 1e18}} {
		if err := fs.SetAttr(a.ID, s); err != nil {
			t.Fatal(err)
		}
	}
	st, err := fs.Stat(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n := Opens().Sub(before).Total(); n != 0 {
		t.Errorf("%d opens after the create, want 0 (%+v)", n, Opens().Sub(before))
	}
	if st.Size != 4 || st.Mode != SIFREG|0o644 || st.Mtime != 1e18 {
		t.Errorf("stat: size %d mode %#o mtime %d", st.Size, st.Mode, st.Mtime)
	}
	// A chmod that changes the mode writes the stream: one open.
	before = Opens()
	if err := fs.SetAttr(a.ID, SetAttr{HasMode: true, Mode: 0o755}); err != nil {
		t.Fatal(err)
	}
	if c := Opens().Sub(before); c.Total() != 1 || c.Stream != 1 {
		t.Errorf("chmod 0755: %+v, want one stream open", c)
	}
	fs.flushHeld()
	if st, err := fs.Stat(a.ID); err != nil || st.Mode != SIFREG|0o755 {
		t.Errorf("after the handle is closed: mode %#o, %v", st.Mode, err)
	}
}

// A write through the held handle moves the write time at once, and the
// close does not move it again.
func TestHeldWriteTime(t *testing.T) {
	fs, dir := newFS(t, Options{})
	a := mustCreate(t, fs, fs.Root(), "f", Spec{Mode: 0o644})
	time.Sleep(30 * time.Millisecond)
	start := time.Now().UnixNano()
	if _, err := fs.WriteAt(a.ID, []byte("data"), 0); err != nil {
		t.Fatal(err)
	}
	st, err := fs.Stat(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mtime < start-int64(time.Millisecond) {
		t.Errorf("mtime %d is before the write (%d)", st.Mtime, start)
	}
	time.Sleep(30 * time.Millisecond)
	fs.flushHeld()
	fi, err := os.Stat(filepath.Join(dir, "f"))
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.ModTime().UnixNano(); got/100 != st.Mtime/100 {
		t.Errorf("mtime after the close %d, before %d: the close moved it", got, st.Mtime)
	}
}

// Windows can replace a file whose create handle is held (an editor's safe
// save, c/storage's write-and-rename from another process).
func TestHeldFileReplacedFromWindows(t *testing.T) {
	fs, dir := newFS(t, Options{})
	mustCreate(t, fs, fs.Root(), "f", Spec{Mode: 0o644})
	tmp := filepath.Join(dir, "f.tmp")
	if err := os.WriteFile(tmp, []byte("new"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, "f")); err != nil {
		t.Errorf("replace by rename while the handle is held: %v", err)
	}
}
