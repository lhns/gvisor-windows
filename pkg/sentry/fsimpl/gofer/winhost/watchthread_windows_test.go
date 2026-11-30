//go:build windows

package winhost

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// Windows cancels a pending read when the thread that issued it exits. A
// goroutine that ends locked to its thread (as each winstub debugger loop
// does) ends the thread, so the watch must not leave its read on the thread
// of whoever called Watch (results 3b: the watch ended and the mount
// revalidated every path from then on).
func TestWatchOutlivesCallerThread(t *testing.T) {
	fs, dir := newFS(t, Options{})
	_, ends0, _ := WatchStats()
	var c changes
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread ends with the goroutine
		errc <- fs.Watch(c.add)
	}()
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // the caller's thread is gone by now
	os.WriteFile(filepath.Join(dir, "after.txt"), []byte("1"), 0o666)
	if _, ok := c.waitFor("after.txt", Added); !ok {
		t.Errorf("no Added event after the thread that called Watch ended")
	}
	select {
	case <-fs.WatchDone():
		_, _, last := WatchStats()
		t.Errorf("the watch ended: %s", last)
	default:
	}
	if _, ends, last := WatchStats(); ends != ends0 {
		t.Errorf("watch ends went from %d to %d (last: %s)", ends0, ends, last)
	}
}
