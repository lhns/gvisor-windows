//go:build windows

package winhost

import (
	"sync/atomic"

	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/sentry/profkeys"
)

// OpenCounts counts the NT opens (NtCreateFile) of the host layer by kind.
// An open costs 0.1 ms on a CI runner and 1 to 3 ms on a VM with an
// on-access scanner (docs/results/2t-cold-pull.md), so the count per guest
// operation is what the speed of an unpack comes down to.
type OpenCounts struct {
	ByID     uint64 // a file or directory by its file ID
	Child    uint64 // a name relative to a directory handle
	Stream   uint64 // the metadata stream, relative to the file's handle
	Path     uint64 // an absolute NT path
	NotFound uint64 // opens of any kind that found nothing
	// Watch counts the opens of the watch (a Modified event is checked
	// against the state of our own writes); they run on the watch's
	// goroutine, not in the guest's operations, and are not in Total.
	Watch uint64
}

// Total is the number of opens.
func (c OpenCounts) Total() uint64 { return c.ByID + c.Child + c.Stream + c.Path }

// Sub returns c minus d.
func (c OpenCounts) Sub(d OpenCounts) OpenCounts {
	return OpenCounts{c.ByID - d.ByID, c.Child - d.Child, c.Stream - d.Stream, c.Path - d.Path, c.NotFound - d.NotFound, c.Watch - d.Watch}
}

var (
	countOpens atomic.Bool
	openCounts [6]atomic.Uint64
)

// CountOpens turns counting on or off (off by default; for tests and
// measurements).
func CountOpens(on bool) { countOpens.Store(on) }

// Opens returns the counts since the process started counting.
func Opens() OpenCounts {
	return OpenCounts{openCounts[0].Load(), openCounts[1].Load(), openCounts[2].Load(), openCounts[3].Load(), openCounts[4].Load(), openCounts[5].Load()}
}

// noteWatchOpen moves the last open counted as relative to a directory to
// the watch's count.
func noteWatchOpen() {
	if countOpens.Load() {
		openCounts[1].Add(^uint64(0))
		openCounts[5].Add(1)
	}
}

// openKeys are the GVISOR_PROFSTATS keys of the kinds of OpenCounts, so that a
// workload's opens can be counted outside the tests (the watch's opens are under
// "relative to a directory" there).
var openKeys = [...]string{"winhost NtCreateFile: by file ID", "winhost NtCreateFile: relative to a directory", "winhost NtCreateFile: metadata stream", "winhost NtCreateFile: absolute path"}

func noteOpen(root windows.Handle, us *windows.NTUnicodeString, options uint32, err error) {
	if !countOpens.Load() && !profkeys.On {
		return
	}
	k := 3
	switch {
	case options&windows.FILE_OPEN_BY_FILE_ID != 0:
		k = 0
	case root != 0 && us.Length >= 2 && *us.Buffer == ':':
		k = 2
	case root != 0:
		k = 1
	}
	if profkeys.On {
		profkeys.Count(openKeys[k], 0)
		if err != nil {
			profkeys.Count("winhost NtCreateFile: failed", 0)
		}
	}
	if !countOpens.Load() {
		return
	}
	openCounts[k].Add(1)
	if err != nil {
		openCounts[4].Add(1)
	}
}
