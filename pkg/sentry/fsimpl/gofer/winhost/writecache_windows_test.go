//go:build windows

package winhost

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// expire waits until the parked handles are gone (the evictor's period).
func expire(t *testing.T, fs *FS) {
	t.Helper()
	deadline := time.Now().Add(writeIdle + 2*time.Second)
	for fs.hasParked() {
		if time.Now().After(deadline) {
			t.Fatalf("handles still parked after %v", writeIdle+2*time.Second)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func winMtime(t *testing.T, p string) time.Time {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.ModTime()
}

// The first write of a file uses a handle of its own; the second parks one
// and stamps the time through it at once; a third leaves its time pending:
// Stat shows it at once, Windows once the handle expires.
func TestWriteCacheTimes(t *testing.T) {
	for _, watch := range []bool{false, true} {
		fs, dir := newFS(t, Options{})
		if watch {
			if err := fs.Watch(func(Change) {}); err != nil {
				t.Fatal(err)
			}
		}
		a := mustCreate(t, fs, fs.Root(), "f", Spec{Mode: 0o644})
		p := filepath.Join(dir, "f")
		time.Sleep(30 * time.Millisecond)
		t1 := time.Now()
		if _, err := fs.WriteAt(a.ID, []byte("one"), 0); err != nil {
			t.Fatal(err)
		}
		if fs.hasParked() {
			t.Errorf("watch %v: a handle parked after one write", watch)
		}
		if _, err := fs.WriteAt(a.ID, []byte("two"), 3); err != nil {
			t.Fatal(err)
		}
		if !fs.hasParked() {
			t.Fatalf("watch %v: no handle parked after a second write", watch)
		}
		if mt := winMtime(t, p); mt.Before(t1.Add(-time.Millisecond)) {
			t.Errorf("watch %v: Windows mtime %v before the writes %v", watch, mt, t1)
		}
		time.Sleep(50 * time.Millisecond)
		t2 := time.Now()
		if _, err := fs.WriteAt(a.ID, []byte("333"), 6); err != nil {
			t.Fatal(err)
		}
		st, err := fs.Stat(a.ID)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mtime < t2.UnixNano()-int64(time.Millisecond) {
			t.Errorf("watch %v: Stat mtime %v before the third write %v", watch, time.Unix(0, st.Mtime), t2)
		}
		t.Logf("watch %v: Windows mtime while parked %v (third write %v)", watch, winMtime(t, p), t2)
		expire(t, fs)
		mt := winMtime(t, p)
		if mt.Before(t2.Add(-time.Millisecond)) || mt.After(t2.Add(500*time.Millisecond)) {
			t.Errorf("watch %v: Windows mtime %v after expiry, third write %v", watch, mt, t2)
		}
		if st2, _ := fs.Stat(a.ID); st2.Mtime != mt.UnixNano() {
			t.Errorf("watch %v: Stat mtime %v after expiry, Windows %v", watch, time.Unix(0, st2.Mtime), mt)
		}
		if watch {
			cur := sig{mtime: unixNsToFt(mt.UnixNano()), size: 9}
			if !fs.isSelfSig(a.ID, cur) {
				t.Errorf("state after expiry %+v not recorded as own", cur)
			}
		}
		if b, _ := os.ReadFile(p); string(b) != "onetwo333" {
			t.Errorf("content %q", b)
		}
	}
}

// A guest utimensat after writes survives the parked handle's close.
func TestWriteCacheKeepsSetTime(t *testing.T) {
	fs, dir := newFS(t, Options{})
	a := mustCreate(t, fs, fs.Root(), "f", Spec{Mode: 0o644})
	fs.WriteAt(a.ID, []byte("one"), 0)
	fs.WriteAt(a.ID, []byte("two"), 3)
	fs.WriteAt(a.ID, []byte("333"), 6)
	old := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	if err := fs.SetAttr(a.ID, SetAttr{HasMtime: true, Mtime: old.UnixNano()}); err != nil {
		t.Fatal(err)
	}
	expire(t, fs)
	if mt := winMtime(t, filepath.Join(dir, "f")); !mt.Equal(old) {
		t.Errorf("mtime %v after expiry, set %v", mt, old)
	}
}

// fdatasync and fsync both reach the disk; on NTFS the data-sync flush is
// accepted.
func TestSyncAndSyncData(t *testing.T) {
	fs, dir := newFS(t, Options{})
	a := mustCreate(t, fs, fs.Root(), "f", Spec{Mode: 0o644})
	buf := bytes.Repeat([]byte("x"), 8192)
	for i := 0; i < 20; i++ {
		if _, err := fs.WriteAt(a.ID, buf, int64(i)*8192); err != nil {
			t.Fatal(err)
		}
		sync := fs.SyncData
		if i%2 == 1 {
			sync = fs.Sync
		}
		if err := sync(a.ID); err != nil {
			t.Fatalf("sync %d: %v", i, err)
		}
	}
	if fs.ntfs && noDataSync.Load() {
		t.Errorf("the data-sync flush was refused on NTFS")
	}
	if fi, err := os.Stat(filepath.Join(dir, "f")); err != nil || fi.Size() != 20*8192 {
		t.Errorf("size %v %v", fi.Size(), err)
	}
	// A read-only open of the guest still syncs without error.
	r := mustCreate(t, fs, fs.Root(), "ro", Spec{Mode: 0o444})
	if err := fs.SyncData(r.ID); err != nil {
		t.Errorf("SyncData of a read-only file: %v", err)
	}
}

// A directory's fsync and fdatasync each flush the directory once, through
// SyncDir; a file's flush is not counted as one.
func TestSyncDir(t *testing.T) {
	fs, _ := newFS(t, Options{})
	d := mustCreate(t, fs, fs.Root(), "d", Spec{Mode: SIFDIR | 0o755})
	f := mustCreate(t, fs, d.ID, "f-journal", Spec{Mode: 0o644})
	if _, err := fs.WriteAt(f.ID, []byte("journal"), 0); err != nil {
		t.Fatal(err)
	}
	n0 := DirFlushes()
	if err := fs.SyncData(f.ID); err != nil {
		t.Fatal(err)
	}
	if n := DirFlushes() - n0; n != 0 {
		t.Errorf("a file's fdatasync counted %d directory flushes", n)
	}
	for _, dataOnly := range []bool{true, false} {
		n0 := DirFlushes()
		if err := fs.SyncDir(d.ID, dataOnly); err != nil {
			t.Fatalf("SyncDir(dataOnly=%v): %v", dataOnly, err)
		}
		if n := DirFlushes() - n0; n != 1 {
			t.Errorf("SyncDir(dataOnly=%v) flushed %d times, want 1", dataOnly, n)
		}
	}
	if fs.ntfs && noDataSync.Load() {
		t.Errorf("the data-sync flush of a directory was refused on NTFS")
	}
}

// Replacing a written file by rename does not fall back to delete + rename,
// and renaming the directory of a written file works at once.
func TestWriteCacheRenames(t *testing.T) {
	fs, dir := newFS(t, Options{})
	root := fs.Root()
	b := mustCreate(t, fs, root, "b", Spec{Mode: 0o644})
	fs.WriteAt(b.ID, []byte("old"), 0)
	fs.WriteAt(b.ID, []byte("old"), 0)
	n := mustCreate(t, fs, root, "n", Spec{Mode: 0o644})
	fs.WriteAt(n.ID, []byte("new"), 0)
	fs.SyncData(n.ID)
	fb := renameReplaceFallbacks.Load()
	if err := fs.Rename(root, "n", root, "b", 0); err != nil {
		t.Fatal(err)
	}
	if renameReplaceFallbacks.Load() != fb {
		t.Errorf("replacing a written file fell back to delete + rename")
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "b")); string(got) != "new" {
		t.Errorf("b = %q", got)
	}

	d := mustCreate(t, fs, root, "d", Spec{Mode: SIFDIR | 0o755})
	f := mustCreate(t, fs, d.ID, "f", Spec{Mode: 0o644})
	fs.WriteAt(f.ID, []byte("data"), 0)
	fs.WriteAt(f.ID, []byte("data"), 0)
	fs.ReadAt(f.ID, make([]byte, 4), 0)
	fs.ReadAt(f.ID, make([]byte, 4), 0)
	dr := dirRenameRetries.Load()
	if err := fs.Rename(root, "d", root, "d2", 0); err != nil {
		t.Fatalf("rename of a directory with a written file: %v", err)
	}
	if dirRenameRetries.Load() != dr {
		t.Errorf("rename of a directory with a written file needed %d retries", dirRenameRetries.Load()-dr)
	}

	// From Windows, while handles are parked (ADR 0032 states the outcome).
	fs.WriteAt(f.ID, []byte("more"), 4)
	fs.WriteAt(f.ID, []byte("more"), 4)
	if !fs.hasParked() {
		t.Fatal("no handle parked")
	}
	if err := os.Rename(filepath.Join(dir, "d2"), filepath.Join(dir, "d3")); err != nil {
		t.Errorf("Windows rename of the parent folder of a parked file: %v", err)
	}
	w := mustCreate(t, fs, root, "w", Spec{Mode: 0o644})
	fs.WriteAt(w.ID, []byte("w"), 0)
	fs.WriteAt(w.ID, []byte("w"), 0)
	if !fs.hasParked() {
		t.Fatal("no handle parked")
	}
	os.WriteFile(filepath.Join(dir, "x"), []byte("x"), 0o666)
	// Refused while parked (as while the guest holds the file open); ADR 0032.
	err := os.Rename(filepath.Join(dir, "x"), filepath.Join(dir, "w"))
	t.Logf("Windows replace by rename of a parked file: %v", err)
	expire(t, fs)
	if err := os.Rename(filepath.Join(dir, "x"), filepath.Join(dir, "w")); err != nil {
		t.Errorf("Windows replace by rename after the idle time: %v", err)
	}
}

// A Windows exclusive open fails while a handle is parked (logged) and
// succeeds once it expired; the same for a read handle.
func TestWriteCacheExclusiveOpenAfterIdle(t *testing.T) {
	fs, dir := newFS(t, Options{})
	a := mustCreate(t, fs, fs.Root(), "f", Spec{Mode: 0o644})
	r := mustCreate(t, fs, fs.Root(), "r", Spec{Mode: 0o644})
	fs.WriteAt(a.ID, []byte("data"), 0)
	fs.WriteAt(a.ID, []byte("data"), 0)
	fs.ReadAt(r.ID, make([]byte, 1), 0)
	fs.ReadAt(r.ID, make([]byte, 1), 0)
	excl := func(name string) error {
		p, _ := windows.UTF16PtrFromString(filepath.Join(dir, name))
		h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
		if err == nil {
			windows.CloseHandle(h)
		}
		return err
	}
	t.Logf("exclusive open while parked: write %v, read %v", excl("f"), excl("r"))
	expire(t, fs)
	for _, n := range []string{"f", "r"} {
		if err := excl(n); err != nil {
			t.Errorf("exclusive open of %s after the idle time: %v", n, err)
		}
	}
}

// In watched mode the guest's writes through a parked handle are not
// reported, before or after the handle expires, and a Windows write in
// between is.
func TestWriteCacheWatch(t *testing.T) {
	fs, dir := newFS(t, Options{})
	var c changes
	if err := fs.Watch(c.add); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	a := mustCreate(t, fs, fs.Root(), "g", Spec{Mode: 0o644})
	for i := 0; i < 20; i++ {
		fs.WriteAt(a.ID, []byte("guest data"), int64(i)*10)
		if i%2 == 0 {
			fs.SyncData(a.ID)
		} else {
			fs.Sync(a.ID)
		}
		time.Sleep(10 * time.Millisecond)
	}
	expire(t, fs)
	time.Sleep(300 * time.Millisecond)
	c.mu.Lock()
	for _, ch := range c.got {
		if ch.Path == "g" {
			t.Errorf("own change reported: %+v", ch)
		}
	}
	c.mu.Unlock()

	fs.WriteAt(a.ID, []byte("guest"), 0)
	fs.WriteAt(a.ID, []byte("guest"), 5)
	fs.WriteAt(a.ID, []byte("guest"), 10)
	if err := os.WriteFile(filepath.Join(dir, "g"), []byte("windows wrote this"), 0o666); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.waitFor("g", Modified); !ok {
		t.Errorf("a Windows write while a guest handle is parked was not reported")
	}
}

// A Windows write made while a guest write's time is pending stays a
// Windows change when the pending time is applied (here at once, as the
// evictor may do any time): it is reported, and its newer write time is kept
// rather than moved back to the guest's.
func TestWriteCachePendingTimeAfterWindowsWrite(t *testing.T) {
	fs, dir := newFS(t, Options{})
	var c changes
	if err := fs.Watch(c.add); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	a := mustCreate(t, fs, fs.Root(), "g", Spec{Mode: 0o644})
	for _, s := range []string{"one", "two", "333"} { // the third leaves its time pending
		if _, err := fs.WriteAt(a.ID, []byte(s), 0); err != nil {
			t.Fatal(err)
		}
	}
	if fs.pendingWrite(a.ID) == 0 {
		t.Fatal("no pending write time")
	}
	time.Sleep(50 * time.Millisecond)
	p := filepath.Join(dir, "g")
	if err := os.WriteFile(p, []byte("windows wrote this"), 0o666); err != nil {
		t.Fatal(err)
	}
	winTime := winMtime(t, p)
	fs.evictWrites(true)
	if mt := winMtime(t, p); mt.Before(winTime) {
		t.Errorf("Windows mtime moved back from %v to %v by the guest's pending time", winTime, mt)
	}
	if _, ok := c.waitFor("g", Modified); !ok {
		t.Errorf("a Windows write was not reported when the guest's pending time was applied right after it")
	}
}

// A read through a parked handle sees a Windows write made meanwhile.
func TestReadCacheSeesWindowsWrite(t *testing.T) {
	fs, dir := newFS(t, Options{})
	a := mustCreate(t, fs, fs.Root(), "f", Spec{Mode: 0o644})
	fs.WriteAt(a.ID, []byte("aaaa"), 0)
	buf := make([]byte, 4)
	fs.ReadAt(a.ID, buf, 0)
	fs.ReadAt(a.ID, buf, 0)
	if !fs.hasParked() {
		t.Fatal("no read handle parked")
	}
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("bbbb"), 0o666); err != nil {
		t.Fatal(err)
	}
	if n, err := fs.ReadAt(a.ID, buf, 0); err != nil || string(buf[:n]) != "bbbb" {
		t.Errorf("read %q %v", buf[:n], err)
	}
	if err := fs.Unlink(fs.Root(), "f", false); err != nil {
		t.Fatal(err)
	}
	if fs.hasParked() {
		t.Errorf("handles still parked after the unlink")
	}
}

// A file written more often than writeIdle still gets its write time applied
// within about writeIdle, though its handle never goes idle.
func TestWriteCacheTimeAppliedWhileBusy(t *testing.T) {
	fs, dir := newFS(t, Options{})
	a := mustCreate(t, fs, fs.Root(), "f", Spec{Mode: 0o644})
	fs.WriteAt(a.ID, []byte("x"), 0)
	fs.WriteAt(a.ID, []byte("x"), 0) // parks and stamps
	first := winMtime(t, filepath.Join(dir, "f"))
	start := time.Now()
	for time.Since(start) < writeIdle*5/2 {
		time.Sleep(100 * time.Millisecond)
		if _, err := fs.WriteAt(a.ID, []byte("x"), 0); err != nil {
			t.Fatal(err)
		}
	}
	if mt := winMtime(t, filepath.Join(dir, "f")); !mt.After(first.Add(writeIdle / 2)) {
		t.Errorf("Windows mtime %v after %v of writes, first write %v", mt, time.Since(start), first)
	}
}

// A truncate or an allocate after writes through a parked handle keeps its own
// write time: the parked handle's pending time, older, is not applied over it
// when the handle expires.
func TestWriteCacheSizeChangeTime(t *testing.T) {
	ops := map[string]func(*FS, ID) error{
		"truncate": func(fs *FS, id ID) error { return fs.Truncate(id, 1) },
		"allocate": func(fs *FS, id ID) error { return fs.Allocate(id, 0, 0, 1<<16) },
	}
	for name, op := range ops {
		for _, watch := range []bool{false, true} {
			fs, dir := newFS(t, Options{})
			if watch {
				if err := fs.Watch(func(Change) {}); err != nil {
					t.Fatal(err)
				}
			}
			a := mustCreate(t, fs, fs.Root(), "f", Spec{Mode: 0o644})
			for _, s := range []string{"one", "two", "333"} { // the third leaves its time pending
				if _, err := fs.WriteAt(a.ID, []byte(s), 0); err != nil {
					t.Fatal(err)
				}
			}
			time.Sleep(50 * time.Millisecond)
			t1 := time.Now()
			if err := op(fs, a.ID); err != nil {
				t.Fatal(err)
			}
			expire(t, fs)
			if mt := winMtime(t, filepath.Join(dir, "f")); mt.Before(t1.Add(-time.Millisecond)) {
				t.Errorf("%s, watch %v: Windows mtime %v after expiry, before the %s at %v", name, watch, mt, name, t1)
			}
			if st, err := fs.Stat(a.ID); err != nil || st.Mtime < t1.Add(-time.Millisecond).UnixNano() {
				t.Errorf("%s, watch %v: Stat mtime %v (err %v) after expiry, before the %s at %v", name, watch, time.Unix(0, st.Mtime), err, name, t1)
			}
		}
	}
}

// With NoParkHandles nothing is parked however often the guest reads and
// writes, and a Windows replace by rename (MoveFileEx, an editor's safe save)
// works while the guest reads the file every 100 ms, as before ADR 0032.
func TestNoParkHandles(t *testing.T) {
	fs, dir := newFS(t, Options{NoParkHandles: true})
	a := mustCreate(t, fs, fs.Root(), "f", Spec{Mode: 0o644})
	buf := make([]byte, 4)
	for i := 0; i < 5; i++ {
		if _, err := fs.WriteAt(a.ID, []byte("data"), 0); err != nil {
			t.Fatal(err)
		}
		if _, err := fs.ReadAt(a.ID, buf, 0); err != nil {
			t.Fatal(err)
		}
		if err := fs.SyncData(a.ID); err != nil {
			t.Fatal(err)
		}
	}
	if fs.hasParked() {
		t.Fatal("a handle was parked with NoParkHandles")
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case <-time.After(100 * time.Millisecond):
			}
			if id, err := fs.ResolvePath("f"); err == nil {
				fs.ReadAt(id, buf, 0)
			}
		}
	}()
	failedFirst := 0
	for i := 0; i < 20; i++ {
		tmp := filepath.Join(dir, "f.tmp")
		if err := os.WriteFile(tmp, []byte("v"), 0o666); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(time.Second)
		for first := true; ; first = false {
			err := os.Rename(tmp, filepath.Join(dir, "f"))
			if err == nil {
				break
			}
			if first {
				failedFirst++
			}
			if time.Now().After(deadline) {
				t.Fatalf("replace %d still refused after 1 s: %v", i, err)
			}
			time.Sleep(20 * time.Millisecond)
		}
		time.Sleep(150 * time.Millisecond)
	}
	close(stop)
	<-done
	t.Logf("20 replaces while reading every 100 ms: %d refused on the first try", failedFirst)
	if fs.hasParked() {
		t.Error("a handle was parked with NoParkHandles")
	}
}
