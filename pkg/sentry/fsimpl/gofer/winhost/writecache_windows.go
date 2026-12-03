//go:build windows

package winhost

import (
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/profkeys"
)

// Write handles are kept open for a short while after a write or a sync, so
// a database's write + fdatasync loop does not open and close a handle per
// call (ADR 0032). Each NTFS close of a written handle also stamps the write
// time, a metadata change that the next flush has to commit.
//
// The write time: a handle's first write sets it explicitly through the
// handle (as noteOwnWrite did per write), which also stops NTFS from stamping
// it again on that handle, at close or flush. Later writes through the same
// handle only record the time as pending: it is applied when the handle is
// closed, and by the evictor at most writeIdle after it became pending, also
// while writes go on (not by fsync).
// Meanwhile Stat reports it (attrWith), so the guest sees the new mtime at
// once; Windows programs see it up to writeIdle later. A guest utimensat
// cancels it. The data-sync flush (SyncData) depends on this: a time set
// before it makes it commit metadata, which costs as much as a full flush
// (results 3b).
//
// Reads use the same pool, with handles of their own (readAccess): a handle
// that also wrote could not be opened on a file the guest may only read.
//
// A parked handle is never in use: openWrite takes it out of the list and
// closeWrite puts it back, so neither concurrent calls nor the evictor share
// one. A pinned file uses its pin, as before.

const (
	// writeIdle is how long an unused handle stays open.
	writeIdle = time.Second
	// maxParked caps the parked handles of a mount (the oldest go first).
	maxParked = 64
	// writeAccess is the access of a parked handle: enough for writes,
	// flushes and setting the write time.
	writeAccess = fileWriteData | fileReadAttributes | fileWriteAttributes
	// readAccess is the access of a parked read handle.
	readAccess = fileReadData | fileReadAttributes
)

// ckey names the parked handles of a file, write or read.
type ckey struct {
	id   ID
	read bool
}

// writeHandle is a handle of openWrite.
type writeHandle struct {
	id   ID
	read bool
	h    windows.Handle
	// cached: a parked handle of writeAccess (else a pin's or openID's).
	cached bool
	// stamped: the write time was set through h, so NTFS no longer stamps
	// it on h.
	stamped bool
	gen     uint64 // of its entry when opened; a drop moves the entry's on
	since   time.Time
}

type writeEntry struct {
	idle    []*writeHandle // most recently parked last
	busy    int
	gen     uint64
	pending int64 // Unix ns of a write not yet applied as the write time (0: none)
	// pendingSince is when pending became non-zero: the ticker applies it
	// writeIdle later even if writes keep coming.
	pendingSince time.Time
}

type writeCache struct {
	mu     sync.Mutex
	m      map[ckey]*writeEntry
	recent map[ckey]time.Time // files opened once without parking, when
	n      int                // parked handles
	closed bool
	stop   chan struct{}
	done   chan struct{}
}

// openWrite returns a handle that can write and flush id.
func (fs *FS) openWrite(id ID) (*writeHandle, error) { return fs.openCached(id, false) }

// openRead returns a handle that can read id.
func (fs *FS) openRead(id ID) (*writeHandle, error) { return fs.openCached(id, true) }

func (fs *FS) openCached(id ID, read bool) (*writeHandle, error) {
	if h, ok := fs.pinned(id); ok {
		return &writeHandle{id: id, read: read, h: h}, nil
	}
	if fs.opts.NoParkHandles {
		return fs.openUncached(id, read)
	}
	k := ckey{id, read}
	c := &fs.wcache
	c.mu.Lock()
	e := c.m[k]
	if e != nil && len(e.idle) > 0 {
		w := e.idle[len(e.idle)-1]
		e.idle = e.idle[:len(e.idle)-1]
		e.busy++
		c.n--
		c.mu.Unlock()
		return w, nil
	}
	// A file used once (an unpack writes most files in one call) gets a
	// handle of its own as before; one used again within writeIdle gets a
	// parked handle.
	now := time.Now()
	again := now.Sub(c.recent[k]) <= writeIdle
	if !again {
		if c.recent == nil {
			c.recent = map[ckey]time.Time{}
		}
		c.recent[k] = now
	}
	c.mu.Unlock()
	if !again {
		return fs.openUncached(id, read)
	}
	h, err := fs.openParked(id, read)
	if err != nil {
		return fs.openUncached(id, read)
	}
	c.mu.Lock()
	delete(c.recent, k)
	if c.m == nil {
		c.m = map[ckey]*writeEntry{}
	}
	e = c.m[k]
	if e == nil {
		e = &writeEntry{}
		c.m[k] = e
	}
	e.busy++
	w := &writeHandle{id: id, read: read, h: h, cached: true, gen: e.gen}
	c.mu.Unlock()
	return w, nil
}

// openParked opens id for a parked handle, by ID. Any open handle, by ID or
// by name, makes a Windows program's replace by rename (MoveFileEx) of the
// file fail and an exclusive open of it fail; one by name would also block
// renaming the folders above it, one by ID does not (TestWriteCacheRenames).
func (fs *FS) openParked(id ID, read bool) (windows.Handle, error) {
	var t0 int64
	if profkeys.On {
		t0 = profkeys.Now()
	}
	access, what := uint32(writeAccess), "open by ID (openWrite)"
	if read {
		access, what = readAccess, "open by ID (openRead)"
	}
	h, err := ntOpenByID(fs.root, id, access, shareAll, windows.FILE_NON_DIRECTORY_FILE)
	if profkeys.On {
		hostCall(what, t0)
	}
	return h, err
}

func (fs *FS) openUncached(id ID, read bool) (*writeHandle, error) {
	access := fileWriteData | fs.ownNoteAccess()
	if read {
		access = fileReadData
	}
	h, err := fs.openID(id, access)
	if err != nil {
		return nil, err
	}
	return &writeHandle{id: id, read: read, h: h}, nil
}

// closeWrite ends a use of w: it is parked, or closed if the mount is closing
// or its file was dropped meanwhile.
func (fs *FS) closeWrite(w *writeHandle) {
	if !w.cached {
		fs.closeID(w.id, w.h)
		return
	}
	c := &fs.wcache
	c.mu.Lock()
	k := ckey{w.id, w.read}
	e := c.m[k]
	e.busy--
	if c.closed || w.gen != e.gen {
		pend := e.pending
		e.pending = 0
		fs.removeIfEmpty(k, e)
		c.mu.Unlock()
		fs.closeParked(w, pend)
		return
	}
	w.since = time.Now()
	e.idle = append(e.idle, w)
	c.n++
	var old *writeHandle
	var oldPend int64
	if c.n > maxParked {
		old, oldPend = c.takeOldest()
		if old != nil {
			ok := ckey{old.id, old.read}
			fs.removeIfEmpty(ok, c.m[ok])
		}
	}
	c.mu.Unlock()
	if old != nil {
		fs.closeParked(old, oldPend)
	}
}

// takeOldest removes the parked handle parked longest ago, and the pending
// time of its file if it was the file's last handle.
func (c *writeCache) takeOldest() (*writeHandle, int64) {
	var oe *writeEntry
	for _, e := range c.m {
		if len(e.idle) > 0 && (oe == nil || e.idle[0].since.Before(oe.idle[0].since)) {
			oe = e
		}
	}
	if oe == nil {
		return nil, 0
	}
	w := oe.idle[0]
	oe.idle = oe.idle[1:]
	c.n--
	var pend int64
	if len(oe.idle) == 0 && oe.busy == 0 {
		pend, oe.pending = oe.pending, 0
	}
	return w, pend
}

// removeIfEmpty forgets e once it holds nothing (c.mu held).
func (fs *FS) removeIfEmpty(k ckey, e *writeEntry) {
	if e != nil && len(e.idle) == 0 && e.busy == 0 && e.pending == 0 {
		delete(fs.wcache.m, k)
	}
}

// closeParked applies pend (if any) as the write time through w and closes it.
func (fs *FS) closeParked(w *writeHandle, pend int64) {
	if pend != 0 {
		fs.stampPending(w, pend)
	}
	if profkeys.On {
		defer hostCall("CloseHandle (closeWrite)", profkeys.Now())
	}
	windows.CloseHandle(w.h)
}

// stamp sets the write time of w's file to t (Unix ns) through w and records
// the state for the watch.
func (fs *FS) stamp(w *writeHandle, t int64) {
	var t0 int64
	if profkeys.On {
		t0 = profkeys.Now()
	}
	bi := fileBasicInfo{LastWriteTime: unixNsToFt(t)}
	_ = setInfo(w.h, classBasic, unsafe.Pointer(&bi), uint32(unsafe.Sizeof(bi)))
	w.stamped = true
	if profkeys.On {
		hostCall("set LastWriteTime (stamp)", t0)
	}
	if fs.watching.Load() {
		fs.noteSelfHandle(w.id, w.h)
	}
}

// stampPending applies a pending write time t, unless the file was changed
// through another handle since (a Windows program's write): that change has a
// newer time, or a state other than the one our last write left. Applying t
// would move its time back and record its state as ours, so the watch would
// drop it (TestWriteCachePendingTimeAfterWindowsWrite).
func (fs *FS) stampPending(w *writeHandle, t int64) {
	var bi fileBasicInfo
	var si fileStandardInfo
	if getInfo(w.h, classBasic, unsafe.Pointer(&bi), uint32(unsafe.Sizeof(bi))) == nil &&
		getInfo(w.h, classStandard, unsafe.Pointer(&si), uint32(unsafe.Sizeof(si))) == nil {
		if bi.LastWriteTime > unixNsToFt(t) || fs.isForeignSig(w.id, sig{mtime: bi.LastWriteTime, size: si.EndOfFile}) {
			return
		}
	}
	fs.stamp(w, t)
}

// wrote records a write through w that changed the file.
func (fs *FS) wrote(w *writeHandle) {
	if !w.cached {
		fs.noteOwnWrite(w.id, w.h)
		return
	}
	now := time.Now().UnixNano()
	if !w.stamped {
		fs.stamp(w, now)
		return
	}
	c := &fs.wcache
	c.mu.Lock()
	e := c.m[ckey{w.id, false}]
	if e.pending == 0 {
		e.pendingSince = time.Unix(0, now)
	}
	e.pending = now
	c.mu.Unlock()
	if fs.watching.Load() {
		// The state the watch will see until the time is applied.
		fs.noteSelfHandle(w.id, w.h)
	}
}

// pendingWrite is the pending write time of id (0: none), for Stat.
func (fs *FS) pendingWrite(id ID) int64 {
	c := &fs.wcache
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.m[ckey{id, false}]; e != nil {
		return e.pending
	}
	return 0
}

// cancelPending forgets a pending write time of id: the guest set the times,
// or a change through another handle set a newer one (dataChanged).
func (fs *FS) cancelPending(id ID) {
	c := &fs.wcache
	c.mu.Lock()
	k := ckey{id, false}
	if e := c.m[k]; e != nil {
		e.pending = 0
		fs.removeIfEmpty(k, e)
	}
	c.mu.Unlock()
}

// dataChanged records a change of id's data made through h, a handle of its
// own (a truncate or an allocate): the write time is set to now through h, and
// a parked handle's pending time, older, is dropped, else the evictor would
// later move the time back to it.
func (fs *FS) dataChanged(id ID, h windows.Handle) {
	fs.cancelPending(id)
	if fs.watching.Load() {
		fs.noteOwnWrite(id, h) // (sets the time too)
		return
	}
	bi := fileBasicInfo{LastWriteTime: unixNsToFt(time.Now().UnixNano())}
	_ = setInfo(h, classBasic, unsafe.Pointer(&bi), uint32(unsafe.Sizeof(bi)))
}

// dropWrites closes the parked handles of id, write and read, applying its
// pending time, so Windows can replace the file by rename (a handle by ID
// prevents it, TestRenameReplaceProbe). A handle in use is closed when its
// use ends.
func (fs *FS) dropWrites(id ID) {
	c := &fs.wcache
	var idle []*writeHandle
	var pend int64
	c.mu.Lock()
	for _, k := range [2]ckey{{id, false}, {id, true}} {
		delete(c.recent, k)
		e := c.m[k]
		if e == nil {
			continue
		}
		e.gen++
		c.n -= len(e.idle)
		if len(e.idle) > 0 && !k.read {
			pend, e.pending = e.pending, 0
		}
		idle = append(idle, e.idle...)
		e.idle = nil
		fs.removeIfEmpty(k, e)
	}
	c.mu.Unlock()
	for i, w := range idle {
		if i == 0 {
			fs.closeParked(w, pend) // (a write handle comes first)
		} else {
			fs.closeParked(w, 0)
		}
	}
}

// hasParked says whether any handle is parked.
func (fs *FS) hasParked() bool {
	c := &fs.wcache
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n > 0
}

// evictWrites closes handles parked longer than writeIdle (all if all) and
// applies pending times older than writeIdle through a parked handle.
func (fs *FS) evictWrites(all bool) {
	c := &fs.wcache
	now := time.Now()
	type job struct {
		w    *writeHandle
		pend int64
		keep bool // stamp only, park again
	}
	var jobs []job
	c.mu.Lock()
	for k, t := range c.recent {
		if all || now.Sub(t) > writeIdle {
			delete(c.recent, k)
		}
	}
	for k, e := range c.m {
		n := 0
		for _, w := range e.idle {
			if all || now.Sub(w.since) > writeIdle {
				jobs = append(jobs, job{w: w})
				c.n--
			} else {
				e.idle[n] = w
				n++
			}
		}
		e.idle = e.idle[:n]
		if e.pending != 0 && (all || len(e.idle)+e.busy == 0 || now.Sub(e.pendingSince) > writeIdle) {
			switch {
			case len(jobs) > 0 && jobs[len(jobs)-1].w.id == k.id && !jobs[len(jobs)-1].w.read:
				jobs[len(jobs)-1].pend, e.pending = e.pending, 0
			case len(e.idle) > 0:
				w := e.idle[len(e.idle)-1]
				e.idle = e.idle[:len(e.idle)-1]
				e.busy++
				c.n--
				jobs = append(jobs, job{w: w, pend: e.pending, keep: true})
				e.pending = 0
			}
		}
		fs.removeIfEmpty(k, e)
	}
	c.mu.Unlock()
	for _, j := range jobs {
		if j.keep {
			fs.stampPending(j.w, j.pend)
			fs.closeWrite(j.w)
		} else {
			fs.closeParked(j.w, j.pend)
		}
	}
}

func (fs *FS) startWriteEvictor() {
	c := &fs.wcache
	c.stop = make(chan struct{})
	c.done = make(chan struct{})
	go func() {
		defer close(c.done)
		t := time.NewTicker(writeIdle / 4)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				fs.evictWrites(false)
			case <-c.stop:
				return
			}
		}
	}()
}

// closeWrites stops the evictor and closes every parked handle; later
// closeWrite calls close instead of parking.
func (fs *FS) closeWrites() {
	c := &fs.wcache
	if c.stop != nil {
		close(c.stop)
		<-c.done
		c.stop = nil
	}
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	fs.evictWrites(true)
}

// procNtFlushBuffersFileEx is the flush that takes FLUSH_FLAGS_*.
var procNtFlushBuffersFileEx = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtFlushBuffersFileEx")

// flushFileDataSyncOnly is FLUSH_FLAGS_FILE_DATA_SYNC_ONLY (ntifs.h, Windows
// 10 1709 and later): the data, and only the metadata needed to read it back
// (a new size), as fdatasync(2).
const flushFileDataSyncOnly = 0x4

// noDataSync is set once the data-sync flush was refused on this host.
var noDataSync atomic.Bool

// flushDataSync flushes h with the data-sync flag; false if the flag is not
// supported (the caller flushes fully then).
func flushDataSync(h windows.Handle) (bool, error) {
	if noDataSync.Load() || procNtFlushBuffersFileEx.Find() != nil {
		return false, nil
	}
	var iosb windows.IO_STATUS_BLOCK
	st, _, _ := procNtFlushBuffersFileEx.Call(uintptr(h), flushFileDataSyncOnly, 0, 0, uintptr(unsafe.Pointer(&iosb)))
	switch s := windows.NTStatus(st); s {
	case windows.STATUS_SUCCESS:
		return true, nil
	case windows.STATUS_INVALID_PARAMETER, windows.STATUS_NOT_SUPPORTED, windows.STATUS_INVALID_DEVICE_REQUEST, windows.STATUS_NOT_IMPLEMENTED:
		if !noDataSync.Swap(true) {
			log.Infof("winhost: the data-sync flush is not supported (%v): fdatasync flushes fully", s)
		}
		return false, nil
	default:
		return true, toErrno(s)
	}
}
