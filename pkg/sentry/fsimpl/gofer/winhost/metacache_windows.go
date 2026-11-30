//go:build windows

package winhost

import (
	"maps"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/sentry/profkeys"
)

// The metadata stream the backend just wrote or read is remembered by file ID
// for a short while, so the chown, chmod and utimensat an unpacker makes right
// after creating a file do not open the stream to read it back, and do not
// open the file at all when they change nothing. On a host where an open
// costs milliseconds (an on-access scanner) such opens were most of an
// unpack's time (docs/results/2u-host-opens.md).
//
// Only the stream is remembered, no handle: a handle kept open makes Windows
// programs fail to open the file without FILE_SHARE_DELETE, or to replace it,
// meanwhile (seen in CI). Windows programs do not write the stream; another
// sandbox on the same folder could, and its change would be missed here for
// at most metaTTL.
type metaCache struct {
	mu    sync.Mutex
	m     map[ID]metaEntry
	sweep bool // a sweep is scheduled
}

type metaEntry struct {
	// eff is the file's metadata: its stream's, or the mount's defaults if
	// it has none (nil if not known).
	eff     *Metadata
	stream  bool // the file has a stream (then eff is known)
	expires time.Time
}

// metaTTL is how long a stream is remembered (a variable for tests).
var metaTTL = 200 * time.Millisecond

const maxMetaCache = 4096

// knownMeta returns the remembered stream of id (nil: none).
func (fs *FS) knownMeta(id ID) (*Metadata, bool) {
	e, ok := fs.knownEntry(id)
	if !ok || !e.stream {
		return nil, ok
	}
	return e.eff, true
}

// knownEffective returns the remembered metadata of id, stream or defaults.
func (fs *FS) knownEffective(id ID) (*Metadata, bool) {
	e, ok := fs.knownEntry(id)
	return e.eff, ok && e.eff != nil
}

func (fs *FS) knownEntry(id ID) (metaEntry, bool) {
	c := &fs.metas
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[id]
	if !ok || time.Now().After(e.expires) {
		return metaEntry{}, false
	}
	e.eff = cloneMeta(e.eff)
	return e, true
}

// setKnownMeta remembers the stream of id (nil: none, its defaults unknown).
func (fs *FS) setKnownMeta(id ID, m *Metadata) { fs.setKnown(id, m, m != nil) }

// setKnown remembers the metadata of id: eff, from its stream if stream.
func (fs *FS) setKnown(id ID, eff *Metadata, stream bool) {
	c := &fs.metas
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[ID]metaEntry{}
	}
	if len(c.m) >= maxMetaCache {
		clear(c.m)
	}
	c.m[id] = metaEntry{eff: cloneMeta(eff), stream: stream, expires: time.Now().Add(metaTTL)}
	if !c.sweep {
		c.sweep = true
		time.AfterFunc(2*metaTTL, fs.sweepMetas)
	}
}

// forgetMeta drops what is remembered of id.
func (fs *FS) forgetMeta(id ID) {
	c := &fs.metas
	c.mu.Lock()
	delete(c.m, id)
	c.mu.Unlock()
}

func (fs *FS) sweepMetas() {
	c := &fs.metas
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for id, e := range c.m {
		if now.After(e.expires) {
			delete(c.m, id)
		}
	}
	c.sweep = len(c.m) > 0
	if c.sweep {
		time.AfterFunc(2*metaTTL, fs.sweepMetas)
	}
}

// metaOf returns how to read the stream of id through its open handle: what
// is remembered, else the stream itself (then remembered).
func (fs *FS) metaOf(id ID) func(windows.Handle) *Metadata {
	return func(h windows.Handle) *Metadata {
		if m, ok := fs.knownMeta(id); ok {
			return m
		}
		m := fs.readMeta(h)
		fs.setKnownMeta(id, m)
		return m
	}
}

func cloneMeta(m *Metadata) *Metadata {
	if m == nil {
		return nil
	}
	c := *m
	c.Xattrs = maps.Clone(m.Xattrs)
	return &c
}

// noteOwnWrite records, through h and before it is closed, the state a change
// of the file's data left it in: noteSelf without an open of its own. NTFS
// stamps the write time of a written handle when it is closed, which would
// not match the record, but not a time set through the handle
// (TestOwnWriteTimeKept): the time is set to now first.
func (fs *FS) noteOwnWrite(id ID, h windows.Handle) {
	if !fs.watching.Load() {
		return
	}
	var t0 int64
	if profkeys.On {
		t0 = profkeys.Now()
	}
	bi := fileBasicInfo{LastWriteTime: unixNsToFt(time.Now().UnixNano())}
	_ = setInfo(h, classBasic, unsafe.Pointer(&bi), uint32(unsafe.Sizeof(bi)))
	if profkeys.On {
		hostCall("set LastWriteTime (noteOwnWrite)", t0)
		t0 = profkeys.Now()
	}
	fs.noteSelfHandle(id, h)
	if profkeys.On {
		hostCall("query basic + standard info (noteOwnWrite)", t0)
	}
}

// ownNoteAccess is the access a writer's handle needs for noteOwnWrite.
func (fs *FS) ownNoteAccess() uint32 {
	if fs.watching.Load() {
		return fileReadAttributes | fileWriteAttributes
	}
	return 0
}

// noteOwnAttrs is noteSelf through h after a change of only the metadata
// stream or the times (closing such a handle does not move the write time).
func (fs *FS) noteOwnAttrs(id ID, h windows.Handle) {
	if fs.watching.Load() {
		fs.noteSelfHandle(id, h)
	}
}
