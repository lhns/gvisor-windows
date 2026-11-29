//go:build windows

package winhost

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A directory rename refused because another program has something below it
// open succeeds once the program lets go (results 2t: a layer's rename to
// diff failed while `du` walked the store).
func TestRenameDirectoryRetriesWhileHeld(t *testing.T) {
	fs, dir := newFS(t, Options{})
	root := fs.Root()
	d := mustCreate(t, fs, root, "d", Spec{Mode: SIFDIR | 0o755})
	mustCreate(t, fs, d.ID, "f", Spec{Mode: 0o644})
	mustCreate(t, fs, d.ID, "sub", Spec{Mode: SIFDIR | 0o755})
	name := "d"
	refused := false
	for i, held := range []string{"f", "sub"} {
		h, err := os.Open(filepath.Join(dir, name, held)) // another program's handle
		if err != nil {
			t.Fatal(err)
		}
		time.AfterFunc(50*time.Millisecond, func() { h.Close() })
		before := dirRenameRetries.Load()
		start := time.Now()
		to := name + "x"
		err = fs.Rename(root, name, root, to, 0)
		tries := dirRenameRetries.Load() - before
		t.Logf("rename with %s below held for 50 ms: %v after %v, %d new tries", held, err, time.Since(start).Round(time.Millisecond), tries)
		if err != nil {
			t.Fatalf("rename %d: %v", i, err)
		}
		if _, err := os.Stat(filepath.Join(dir, to, held)); err != nil {
			t.Errorf("after the rename: %v", err)
		}
		refused = refused || tries > 0
		name = to
	}
	if !refused {
		t.Errorf("Windows renamed the directory at once although something below it was open: the retry was not exercised")
	}

	// Held for good: the rename gives up after the backoff and reports the error.
	g, err := os.Open(filepath.Join(dir, name, "f"))
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	start := time.Now()
	err = fs.Rename(root, name, root, "y", 0)
	took := time.Since(start)
	t.Logf("rename with a file below held throughout: %v after %v", err, took.Round(time.Millisecond))
	if took > 3*time.Second {
		t.Errorf("a refused rename took %v", took)
	}
}

// The watch reports none of the changes an unpack by the guest makes.
func TestWatchIgnoresOwnUnpack(t *testing.T) {
	fs, _ := newFS(t, Options{})
	var c changes
	if err := fs.Watch(c.add); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	root := fs.Root()
	layer := mustCreate(t, fs, root, "tmp-layer", Spec{Mode: SIFDIR | 0o700})
	data := make([]byte, 32<<10)
	for i := 0; i < 30; i++ {
		a := mustCreate(t, fs, layer.ID, "f"+string(rune('a'+i%26))+string(rune('0'+i/26)), Spec{Mode: 0o644})
		for k := 0; k < 2; k++ {
			if _, err := fs.WriteAt(a.ID, data, int64(k*len(data))); err != nil {
				t.Fatal(err)
			}
		}
		steps := []SetAttr{
			{HasUID: true, HasGID: true},
			{HasMode: true, Mode: 0o644},
			{HasMode: true, Mode: 0o755},
			{HasAtime: true, Atime: 1e18, HasMtime: true, Mtime: 1e18},
		}
		for _, s := range steps {
			if err := fs.SetAttr(a.ID, s); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := fs.Rename(root, "tmp-layer", root, "diff", 0); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond) // (rechecks run 40 ms after an event)
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, ch := range c.got {
		t.Errorf("own change reported: %v %q", ch.Action, ch.Path)
	}
}
