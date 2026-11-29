//go:build windows

package winhost

import (
	"maps"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The handle a create opens is kept for a short while instead of being
// closed, so the operations an unpacker makes right after creating a file
// (write, chown, chmod, utimensat, stat) use it instead of each opening the
// file by ID; the metadata stream it last read or wrote is kept with it, so
// a chown or chmod does not read the stream back. On a host where an open
// costs milliseconds (an on-access scanner) these opens were most of an
// unpack's time (docs/results/2u-host-opens.md).
//
// Only handles of regular files the backend created are kept: they are
// opened by name, so Windows can still replace the file by rename (a handle
// opened by ID would make that fail, see pinByName), and like the directory
// cache they hold up renames of the folders above them only for heldTTL, and
// not at all for the backend's own renames and deletes, which close them
// first.
type heldFiles struct {
	mu    sync.Mutex
	m     map[ID]*heldFile
	sweep bool // a sweep is scheduled
}

type heldFile struct {
	h       windows.Handle
	refs    int
	expires time.Time
	// dead is set when the handle is to be closed once unused; a dead entry
	// stays in the map only while in use.
	dead bool
	// meta is the file's metadata stream (nil: none), as written or read
	// through h.
	meta *Metadata
}

const (
	heldTTL      = 200 * time.Millisecond
	maxFilesHeld = 64
	heldAccess   = fileReadAttributes | fileWriteAttributes | fileReadEA | fileWriteEA | deleteAccess | fileReadData | fileWriteData | fileAppendData
)

// hold keeps h, the handle of the regular file id just created (opened with
// heldAccess, with the stream meta), and takes ownership of it.
func (fs *FS) hold(id ID, h windows.Handle, meta *Metadata) {
	c := &fs.held
	c.mu.Lock()
	if c.m == nil {
		c.m = map[ID]*heldFile{}
	}
	var cl map[ID]*heldFile
	if len(c.m) >= maxFilesHeld {
		cl = c.dropLocked(func(e *heldFile) bool { return true })
	}
	if _, ok := c.m[id]; ok { // (a dead entry in use: the ID was reused)
		c.mu.Unlock()
		windows.CloseHandle(h)
		fs.closeHeld(cl)
		return
	}
	c.m[id] = &heldFile{h: h, expires: time.Now().Add(heldTTL), meta: cloneMeta(meta)}
	if !c.sweep {
		c.sweep = true
		time.AfterFunc(2*heldTTL, fs.sweepHeld)
	}
	c.mu.Unlock()
	fs.closeHeld(cl)
}

// heldHandle returns the held handle of id with a reference taken, or 0.
func (fs *FS) heldHandle(id ID) windows.Handle {
	c := &fs.held
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[id]
	if !ok || e.dead || time.Now().After(e.expires) {
		return 0
	}
	e.refs++
	return e.h
}

// releaseHeld drops a reference taken by heldHandle; false if h is not a held
// handle of id.
func (fs *FS) releaseHeld(id ID, h windows.Handle) bool {
	c := &fs.held
	c.mu.Lock()
	e, ok := c.m[id]
	if !ok || e.h != h || e.refs == 0 {
		c.mu.Unlock()
		return false
	}
	e.refs--
	var cl map[ID]*heldFile
	if e.refs == 0 && e.dead {
		delete(c.m, id)
		cl = map[ID]*heldFile{id: e}
	}
	c.mu.Unlock()
	fs.closeHeld(cl)
	return true
}

// heldMeta returns the stream known for the held handle h of id.
func (fs *FS) heldMeta(id ID, h windows.Handle) (*Metadata, bool) {
	c := &fs.held
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.m[id]; ok && e.h == h {
		return cloneMeta(e.meta), true
	}
	return nil, false
}

// setHeldMeta records the stream written through h if it is the held handle
// of id.
func (fs *FS) setHeldMeta(id ID, h windows.Handle, m *Metadata) {
	c := &fs.held
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.m[id]; ok && e.h == h {
		e.meta = cloneMeta(m)
	}
}

// heldWritten returns the held handle of id after a change of ours went
// through it, with a reference taken (0 if none).
func (fs *FS) heldWritten(id ID) windows.Handle {
	c := &fs.held
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[id]
	if !ok || e.dead {
		return 0
	}
	e.refs++
	return e.h
}

// flushHeld closes the held handles; those in use close when released.
func (fs *FS) flushHeld() {
	c := &fs.held
	c.mu.Lock()
	cl := c.dropLocked(func(e *heldFile) bool { return true })
	c.mu.Unlock()
	fs.closeHeld(cl)
}

func (fs *FS) sweepHeld() {
	c := &fs.held
	c.mu.Lock()
	now := time.Now()
	cl := c.dropLocked(func(e *heldFile) bool { return now.After(e.expires) })
	c.sweep = len(c.m) > 0
	if c.sweep {
		time.AfterFunc(2*heldTTL, fs.sweepHeld)
	}
	c.mu.Unlock()
	fs.closeHeld(cl)
}

// dropLocked marks the entries that match as dead and removes the unused
// ones, which the caller closes (closeHeld) after unlocking.
func (c *heldFiles) dropLocked(match func(*heldFile) bool) map[ID]*heldFile {
	var cl map[ID]*heldFile
	for id, e := range c.m {
		if !match(e) {
			continue
		}
		e.dead = true
		if e.refs == 0 {
			delete(c.m, id)
			if cl == nil {
				cl = map[ID]*heldFile{}
			}
			cl[id] = e
		}
	}
	return cl
}

// closeHeld closes dropped entries (outside the lock: closing a written file
// can take milliseconds with a filter driver).
func (fs *FS) closeHeld(cl map[ID]*heldFile) {
	for _, e := range cl {
		windows.CloseHandle(e.h)
	}
}

// stampWrite sets the write time of id to now after a change of its data
// through h, if h is its held handle. NTFS stamps the time of a written
// handle when the handle is closed, which for a held one is up to heldTTL
// after the write: the guest would see the time move without a write, and
// the state noteSelf records would not be the final one (the watch would
// report our own write). A time set through the handle is not stamped again
// at the close (TestHeldWriteTime).
func (fs *FS) stampWrite(id ID, h windows.Handle) {
	c := &fs.held
	c.mu.Lock()
	e, ok := c.m[id]
	held := ok && e.h == h
	c.mu.Unlock()
	if !held {
		return
	}
	bi := fileBasicInfo{LastWriteTime: unixNsToFt(time.Now().UnixNano())}
	_ = setInfo(h, classBasic, unsafe.Pointer(&bi), uint32(unsafe.Sizeof(bi)))
}

func cloneMeta(m *Metadata) *Metadata {
	if m == nil {
		return nil
	}
	c := *m
	c.Xattrs = maps.Clone(m.Xattrs)
	return &c
}
