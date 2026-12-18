// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build windows && amd64

package winstub

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"gvisor.dev/gvisor/pkg/sentry/profkeys"
)

// The patched-text cache kept on disk across engine starts (ADR 0067).
//
// A folder (WINSTUB_TEXTCACHE_DIR) holds:
//   - key.bin: the 32-byte install key, protected with DPAPI;
//   - seg-NNNNN.bin: append-only segments of entries, up to 64 MB each, a new one at
//     each start. A record is: key length, body length (uint32 each), the key, the
//     body (textdisk_codec_windows.go), and the MAC of generation, key and body;
//   - index.log: an append-only log of MAC'd records (the shared veneer slots, the
//     entries with where they are, segments used, entries dropped), written by the same
//     background writer after the entry. It is rewritten compacted at each start.
//
// Nothing is mapped and nothing is trusted before its MAC: a planted, corrupted or
// torn record is skipped and counted, and the text is patched as without the cache.

const (
	diskFmt      = 1
	diskKeyFile  = "key.bin"
	diskLogFile  = "index.log"
	diskSegMax   = 64 << 20
	diskQueueMax = 4096 // (a cold start of a large program stores hundreds of entries in a burst: a skipped one breaks the history chain of every later lookup of that program at the next start)
	diskMaxBody  = 1 << 31
	diskUseEvery = 60 // seconds between two logged uses of a segment
)

// diskQueueBytes bounds the entries queued for the writer, by their size: a queued entry is
// pinned, also after the memory cache let it go. An entry over it is taken when the queue is empty.
var diskQueueBytes int64 = 128 << 20

// diskMinFree is the free space kept when no mount tells the space reserve (ADR 0044).
var diskMinFree uint64 = 512 << 20

var segName = regexp.MustCompile(`^seg-(\d{5,})\.bin$`)

// diskCaches are the caches open (FlushTextCache and NoteHostFolder reach them).
var diskCaches struct {
	sync.Mutex
	l []*diskCache
}

// Why an entry was refused.
const (
	refMAC = iota
	refKey
	refParse
	refVeneer
	refSection
	refRead
	refGen
	nRefuse
)

var refuseNames = [nRefuse]string{"mac", "key mismatch", "parse", "shared veneer", "section", "read", "generation"}

// diskRef is an entry in the index.
type diskRef struct {
	key         textKey
	n           int
	sum         [32]byte
	bases       [2]uint64
	size        int
	seg         uint32
	off, length uint64
	last        int64
	slots       []uint32
	secs        uint64 // bytes of the text sections in the record's body (0: not known, the whole record is read)
}

type diskSeg struct {
	id     uint32
	size   int64
	last   int64
	logged int64 // time of the last use written to the log
	n      int   // entries in the index
	rf     *os.File
	bad    bool // could not be opened or read: its entries miss
}

type diskJob struct {
	e     *textEntry
	c     *textCache
	meta  []byte
	flush chan struct{}
	use   uint32 // a segment used (with use != 0)
	at    int64
}

type diskCache struct {
	p        *Platform
	dir      string
	resolved string
	gen      [32]byte
	key      []byte
	bound    int64
	off      atomic.Bool
	closed   atomic.Bool
	offOnce  sync.Once

	mu     sync.Mutex // the index, the segments, the slots
	idx    map[textKey][]*diskRef
	slots  []veneerSlot
	slotID map[veneerSlot]uint32
	segs   map[uint32]*diskSeg
	total  int64

	q    chan diskJob
	stop chan struct{}
	done chan struct{}

	// owned by the writer goroutine
	cur     *os.File
	curSeg  *diskSeg
	ilog    *os.File
	nextSeg uint32
	freeAt  time.Time
	free    uint64

	// Counters (tests; the profkeys carry them in a run).
	hits, misses, writes, drops atomic.Uint64
	queued                      atomic.Int64 // bytes of the entries in the queue (diskQueueBytes)
	refused                     [nRefuse]atomic.Uint64
	bytesWritten, bytesRead     atomic.Uint64
	loadNS                      int64 // time to load the index at start
}

func (d *diskCache) refuse(why int, ref *diskRef) {
	d.refused[why].Add(1)
	if profkeys.On {
		profkeys.Count("winstub text disk: refused, "+refuseNames[why], 0)
	}
	if ref != nil {
		d.dropRef(ref) // (a miss from here on; the log is compacted at the next start)
	}
}

// stats is the memdump's part for the cache on disk ("" if none).
func (d *diskCache) stats() string {
	if d == nil {
		return ""
	}
	d.mu.Lock()
	n, total := 0, d.total
	for _, l := range d.idx {
		n += len(l)
	}
	d.mu.Unlock()
	refused := uint64(0)
	for i := range d.refused {
		refused += d.refused[i].Load()
	}
	return fmt.Sprintf("; disk: off %v, index load %.1f ms, %d entries, %d MB, %d hits, %d misses, %d refused, %d writes, %d drops, %d MB written, %d MB read",
		d.off.Load(), float64(d.loadNS)/1e6, n, total>>20, d.hits.Load(), d.misses.Load(), refused,
		d.writes.Load(), d.drops.Load(), d.bytesWritten.Load()>>20, d.bytesRead.Load()>>20)
}

// disable turns the cache off for the rest of the run (it logs the first reason).
func (d *diskCache) disable(why string) {
	d.off.Store(true)
	d.offOnce.Do(func() { log.Printf("winstub: the text cache on disk (%s) is off: %s", d.dir, why) })
}

// wants says whether the cache would take an entry now (nil: no cache).
func (d *diskCache) wants() bool {
	return d != nil && !d.off.Load() && !d.closed.Load() // (a full queue drops in offer, counted)
}

// openTextDisk opens the text cache on disk for p (WINSTUB_TEXTCACHE_DIR). A cache
// that cannot be opened is off, with a log line.
func (p *Platform) openTextDisk(dir string) {
	gen, ok := p.generation()
	if !ok {
		log.Printf("winstub: the text cache on disk (%s) is off: this runsc has no Go build ID, so an update could not empty it", dir)
		return
	}
	d, err := openDiskCache(p, dir, gen)
	if err != nil {
		log.Printf("winstub: the text cache on disk (%s) is off: %v", dir, err)
		return
	}
	p.texts.disk = d
}

// openDiskCache opens the cache in dir for p, empties it if its generation is not gen,
// reserves the shared veneers its entries name in p's registry, and starts the writer.
// Call it before p patches anything.
func openDiskCache(p *Platform, dir string, gen [32]byte) (*diskCache, error) {
	t0 := qpc()
	resolved, err := resolvePath(dir)
	if err != nil {
		return nil, err
	}
	if h, in := insideHostFolder(resolved); in {
		return nil, fmt.Errorf("the folder lies inside the host folder %s", h)
	}
	d := &diskCache{
		p: p, dir: dir, resolved: resolved, gen: gen,
		bound: int64(envInt("WINSTUB_TEXTCACHE_DISK_MB", 1024)) << 20,
		idx:   map[textKey][]*diskRef{}, slotID: map[veneerSlot]uint32{}, segs: map[uint32]*diskSeg{},
		q: make(chan diskJob, diskQueueMax), stop: make(chan struct{}), done: make(chan struct{}),
		nextSeg: 1, // (0 is no segment: diskJob.use)
	}
	if err := makeDir(dir); err != nil {
		return nil, err
	}
	if d.key, err = d.loadKey(); err != nil {
		return nil, fmt.Errorf("no install key: %w", err)
	}
	if err := d.loadIndex(); err != nil {
		return nil, err
	}
	d.loadNS = qpc() - t0
	if profkeys.On {
		profkeys.Count("winstub text disk: index load at start", d.loadNS)
	}
	// A new segment is made at the first write.
	go d.run()
	diskCaches.Lock()
	diskCaches.l = append(diskCaches.l, d)
	diskCaches.Unlock()
	if h, in := insideHostFolder(resolved); in { // (a folder noted while it opened)
		d.disable("the folder lies inside the host folder " + h)
	}
	return d, nil
}

// loadKey reads the install key, or makes it at first use.
func (d *diskCache) loadKey() ([]byte, error) {
	path := filepath.Join(d.dir, diskKeyFile)
	blob, err := os.ReadFile(path)
	if err == nil {
		k, err := dpapiUnprotect(blob)
		if err != nil {
			return nil, err
		}
		if len(k) != 32 {
			return nil, errors.New("the key file is damaged")
		}
		return k, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	if blob, err = dpapiProtect(k); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(path, blob); err != nil {
		return nil, err
	}
	return k, nil
}

// writeFileAtomic writes b beside path and renames it into place.
func writeFileAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// emptyFolder removes the cache's own files (never the key, never anything else).
func (d *diskCache) emptyFolder() {
	ents, _ := os.ReadDir(d.dir)
	for _, e := range ents {
		if n := e.Name(); segName.MatchString(n) || n == diskLogFile || n == diskLogFile+".tmp" {
			os.Remove(filepath.Join(d.dir, n))
		}
	}
}

// ---- MACs and keys of the records ----

// mac is the HMAC-SHA256 of two length-prefixed parts under the install key, bound to
// the format, the kind of record and the generation.
func (d *diskCache) mac(kind byte, a, b []byte) [32]byte {
	h := hmac.New(sha256.New, d.key)
	h.Write([]byte{'g', 'w', 'p', 'c', diskFmt, kind})
	h.Write(d.gen[:])
	var l [8]byte
	binary.LittleEndian.PutUint64(l[:], uint64(len(a)))
	h.Write(l[:])
	h.Write(a)
	binary.LittleEndian.PutUint64(l[:], uint64(len(b)))
	h.Write(l[:])
	h.Write(b)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// entryMAC is the MAC of an entry record: the key bytes and the digest of the body.
func (d *diskCache) entryMAC(keyb, body []byte) [32]byte {
	return d.entryMACDigest(keyb, bodyDigest(body), uint64(len(body)))
}

// entryMACDigest is entryMAC of a body that has the digest dg and n bytes.
func (d *diskCache) entryMACDigest(keyb []byte, dg [32]byte, n uint64) [32]byte {
	var tail [40]byte
	copy(tail[:], dg[:])
	binary.LittleEndian.PutUint64(tail[32:], n)
	return d.mac('E', keyb, tail[:])
}

func encodeKey(k textKey) []byte {
	w := &enc{b: make([]byte, 0, 64+len(k.data))}
	w.h32(k.hist)
	w.uv(uint64(k.region))
	w.uv(k.lo)
	w.uv(k.hi)
	w.str(k.data)
	return w.b
}

func decodeKey(b []byte) (k textKey, ok bool) {
	d := &dec{b: b}
	k.hist = d.h32()
	k.region = int(d.uv())
	k.lo, k.hi = d.uv(), d.uv()
	k.data = d.str()
	return k, d.err == nil && len(d.b) == 0 && k.region >= 0 && k.region <= 1
}

// ---- the index log ----

const (
	irecHeader = iota
	irecSlots
	irecEntry
	irecUse
	irecDrop
)

// appendIRec appends one record of the log: payload length, type, payload, MAC.
func (d *diskCache) appendIRec(buf []byte, typ byte, payload []byte) []byte {
	buf = binary.LittleEndian.AppendUint32(buf, uint32(len(payload)))
	buf = append(buf, typ)
	buf = append(buf, payload...)
	m := d.mac('I'+typ, payload, nil)
	return append(buf, m[:]...)
}

func (d *diskCache) slotsRec(l []veneerSlot) []byte {
	w := &enc{}
	w.uv(uint64(len(l)))
	for _, s := range l {
		w.uv(s.key.addr)
		w.h32(s.key.hash)
		w.uv(s.va)
		w.uv(s.vlen)
	}
	return w.b
}

func entryRec(r *diskRef) []byte {
	w := &enc{}
	w.bytes(encodeKey(r.key))
	w.uv(uint64(r.n))
	w.h32(r.sum)
	w.uv(r.bases[0])
	w.uv(r.bases[1])
	w.uv(uint64(r.size))
	w.uv(uint64(r.seg))
	w.uv(r.off)
	w.uv(r.length)
	w.uv(uint64(r.last))
	w.uv(uint64(len(r.slots)))
	for _, s := range r.slots {
		w.uv(uint64(s))
	}
	w.uv(r.secs) // (an older log has none: 0)
	return w.b
}

func (d *diskCache) headerRec() []byte {
	b := []byte{diskFmt}
	return append(b, d.gen[:]...)
}

// loadIndex reads the log, drops what cannot be used (a generation that is not ours
// empties the folder), reserves the shared veneer slots, applies the size bound and
// writes the log again, compacted.
func (d *diskCache) loadIndex() error {
	data, err := os.ReadFile(filepath.Join(d.dir, diskLogFile))
	var entries []*diskRef
	var slots []veneerSlot
	segLast := map[uint32]int64{}
	if err == nil {
		var ok bool
		if entries, slots, segLast, ok = d.parseLog(data); !ok {
			d.emptyFolder()
			entries, slots, segLast = nil, nil, map[uint32]int64{}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		d.disable("cannot read the index")
		return nil
	} else {
		d.emptyFolder() // (segments with no index are no use)
	}

	// The segments on disk: what an entry names must lie inside its file.
	sizes := map[uint32]int64{}
	ents, _ := os.ReadDir(d.dir)
	for _, e := range ents {
		m := segName.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		id, _ := strconv.ParseUint(m[1], 10, 32)
		fi, err := e.Info()
		if err != nil {
			continue
		}
		sizes[uint32(id)] = fi.Size()
		d.nextSeg = max(d.nextSeg, uint32(id)+1)
	}
	keep := entries[:0]
	for _, r := range entries {
		if sz, ok := sizes[r.seg]; ok && r.off+r.length <= uint64(sz) {
			keep = append(keep, r)
		} else {
			d.refused[refRead].Add(1) // (a torn or missing file)
			if profkeys.On {
				profkeys.Count("winstub text disk: entry beyond its file (torn or missing), dropped", 0)
			}
		}
	}
	entries = keep
	segN := map[uint32]int{}
	for _, r := range entries {
		segN[r.seg]++
		segLast[r.seg] = max(segLast[r.seg], r.last)
	}
	for id, sz := range sizes {
		if segN[id] == 0 { // (written, then never indexed: the engine was killed)
			os.Remove(filepath.Join(d.dir, fmt.Sprintf("seg-%05d.bin", id)))
			delete(sizes, id)
			continue
		}
		d.segs[id] = &diskSeg{id: id, size: sz, last: segLast[id], logged: segLast[id], n: segN[id]}
		d.total += sz
	}
	// The size bound: whole segments, the longest unused first.
	if d.total > d.bound {
		order := slices.SortedFunc(func(yield func(*diskSeg) bool) {
			for _, s := range d.segs {
				if !yield(s) {
					return
				}
			}
		}, func(a, b *diskSeg) int {
			if c := cmpU64(uint64(a.last), uint64(b.last)); c != 0 {
				return c
			}
			return cmpU64(uint64(a.id), uint64(b.id))
		})
		for _, s := range order {
			if d.total <= d.bound {
				break
			}
			os.Remove(filepath.Join(d.dir, fmt.Sprintf("seg-%05d.bin", s.id)))
			d.total -= s.size
			delete(d.segs, s.id)
			if profkeys.On {
				profkeys.Count("winstub text disk: segment dropped at start (size bound)", 0)
			}
		}
		keep = entries[:0]
		for _, r := range entries {
			if d.segs[r.seg] != nil {
				keep = append(keep, r)
			}
		}
		entries = keep
	}
	entries = d.reserveSlots(entries, slots)
	if d.off.Load() {
		return nil // (the segments stay for the next start)
	}
	return d.rewriteLog(entries, slots)
}

// parseLog reads the records of the log up to the first one that does not check.
// ok is false if the header is not ours or does not check.
func (d *diskCache) parseLog(b []byte) (entries []*diskRef, slots []veneerSlot, segLast map[uint32]int64, ok bool) {
	segLast = map[uint32]int64{}
	first := true
	type loc struct {
		seg uint32
		off uint64
	}
	at := map[loc]*diskRef{}
	for len(b) >= 4+1+32 {
		plen := uint64(binary.LittleEndian.Uint32(b))
		if uint64(len(b)) < 4+1+plen+32 {
			break // (torn)
		}
		typ, payload, mac := b[4], b[5:5+plen], b[5+plen:5+plen+32]
		b = b[5+plen+32:]
		if first {
			first = false
			if typ != irecHeader || len(payload) != 33 || payload[0] != diskFmt {
				return nil, nil, nil, false
			}
			if !slices.Equal(payload[1:], d.gen[:]) {
				d.refused[refGen].Add(1)
				if profkeys.On {
					profkeys.Count("winstub text disk: refused, generation", 0)
				}
				return nil, nil, nil, false
			}
		}
		want := d.mac('I'+typ, payload, nil)
		if !hmac.Equal(want[:], mac) {
			d.refused[refMAC].Add(1)
			if profkeys.On {
				profkeys.Count("winstub text disk: refused, mac (index)", 0)
			}
			if len(entries) == 0 && len(slots) == 0 && typ == irecHeader {
				return nil, nil, nil, false
			}
			break
		}
		r := &dec{b: payload}
		switch typ {
		case irecSlots:
			n := r.count(37)
			for i := 0; i < n && r.err == nil; i++ {
				var s veneerSlot
				s.key.addr = r.uv()
				s.key.hash = r.h32()
				s.va, s.vlen = r.uv(), r.uv()
				slots = append(slots, s)
			}
		case irecEntry:
			ref := &diskRef{}
			var kok bool
			ref.key, kok = decodeKey(r.bytes())
			ref.n = int(r.uv())
			ref.sum = r.h32()
			ref.bases = [2]uint64{r.uv(), r.uv()}
			ref.size = int(r.uv())
			ref.seg = uint32(r.uv())
			ref.off, ref.length = r.uv(), r.uv()
			ref.last = int64(r.uv())
			for n := r.count(1); n > 0 && r.err == nil; n-- {
				id := r.uv()
				if id >= uint64(len(slots)) {
					r.fail()
					break
				}
				ref.slots = append(ref.slots, uint32(id))
			}
			if r.err == nil && len(r.b) > 0 {
				ref.secs = r.uv()
			}
			if r.err == nil && kok {
				entries = append(entries, ref)
				at[loc{ref.seg, ref.off}] = ref
			}
		case irecUse:
			seg, t := uint32(r.uv()), int64(r.uv())
			if r.err == nil {
				segLast[seg] = max(segLast[seg], t)
			}
		case irecDrop:
			seg, off := uint32(r.uv()), r.uv()
			if x := at[loc{seg, off}]; r.err == nil && x != nil {
				x.length = 0 // (removed below)
			}
		}
	}
	entries = slices.DeleteFunc(entries, func(r *diskRef) bool { return r.length == 0 })
	return entries, slots, segLast, !first
}

// reserveSlots drops the entries whose shared veneer slots conflict (with each other
// or with the area) and reserves the slots of the others in the platform's registry,
// before anything is allocated. The entries used most recently win a conflict.
func (d *diskCache) reserveSlots(entries []*diskRef, slots []veneerSlot) []*diskRef {
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].last > entries[j].last })
	// Slots in the order the entries first name them.
	type canon struct {
		s    veneerSlot
		rank int
		bad  bool
	}
	var order []*canon
	byVal := map[veneerSlot]*canon{}
	byKey := map[veneerKey]*canon{}
	canonOf := func(id uint32) *canon {
		s := slots[id]
		c := byVal[s]
		if c == nil {
			c = &canon{s: s, rank: len(order)}
			byVal[s] = c
			order = append(order, c)
			if other := byKey[s.key]; other != nil {
				c.bad = true // (the same veneer at two places: the first named keeps its)
			} else {
				byKey[s.key] = c
			}
			if !s.valid() {
				c.bad = true
			}
		}
		return c
	}
	for _, r := range entries {
		for _, id := range r.slots {
			canonOf(id)
		}
	}
	good := slices.Clone(order)
	good = slices.DeleteFunc(good, func(c *canon) bool { return c.bad })
	slices.SortFunc(good, func(a, b *canon) int {
		if c := cmpU64(a.s.va, b.s.va); c != 0 {
			return c
		}
		return a.rank - b.rank
	})
	var end uint64
	for _, c := range good {
		if c.s.va < end {
			c.bad = true // (overlaps one named earlier)
			continue
		}
		end = c.s.va + c.s.vlen
	}
	keep := entries[:0]
	for _, r := range entries {
		ok := true
		for _, id := range r.slots {
			if byVal[slots[id]].bad {
				ok = false
				break
			}
		}
		if ok {
			keep = append(keep, r)
		} else if profkeys.On {
			profkeys.Count("winstub text disk: entry dropped, its shared veneer conflicts", 0)
		}
	}
	entries = keep
	// What the survivors name, the least recently used first (given up first).
	var res []veneerSlot
	seen := map[veneerSlot]bool{}
	for i := len(entries) - 1; i >= 0; i-- {
		for _, id := range entries[i].slots {
			if s := slots[id]; !seen[s] {
				seen[s] = true
				res = append(res, s)
			}
		}
	}
	if !d.p.veneers.reserve(res) {
		d.disable("the shared veneer registry was in use")
		return nil
	}
	return entries
}

// rewriteLog writes the log with the entries only (their slots renumbered) and opens it
// for appending; the index in memory is built from it.
func (d *diskCache) rewriteLog(entries []*diskRef, slots []veneerSlot) error {
	var out []byte
	out = d.appendIRec(out, irecHeader, d.headerRec())
	d.slots, d.slotID = nil, map[veneerSlot]uint32{}
	var fresh []veneerSlot
	var recs [][]byte
	for _, r := range entries {
		ids := make([]uint32, len(r.slots))
		for i, old := range r.slots {
			s := slots[old]
			id, ok := d.slotID[s]
			if !ok {
				id = uint32(len(d.slots))
				d.slots = append(d.slots, s)
				d.slotID[s] = id
				fresh = append(fresh, s)
			}
			ids[i] = id
		}
		r.slots = ids
		recs = append(recs, entryRec(r))
		d.idx[r.key] = append(d.idx[r.key], r)
	}
	if len(fresh) > 0 {
		out = d.appendIRec(out, irecSlots, d.slotsRec(fresh))
	}
	for _, rec := range recs {
		out = d.appendIRec(out, irecEntry, rec)
	}
	for _, s := range d.segs {
		w := &enc{}
		w.uv(uint64(s.id))
		w.uv(uint64(s.last))
		out = d.appendIRec(out, irecUse, w.b)
	}
	path := filepath.Join(d.dir, diskLogFile)
	if err := writeFileAtomic(path, out); err != nil {
		d.disable("cannot write the index: " + err.Error())
		return nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		d.disable("cannot append to the index: " + err.Error())
		return nil
	}
	d.ilog = f
	return nil
}

// ---- the writer ----

// offer queues the entry e (pinned by the caller) for the writer, or drops it; the
// meta part of its body is made here, under the address space's lock, because the
// records of the delta are shared with address spaces that go on patching.
func (d *diskCache) offer(c *textCache, e *textEntry) {
	if d.off.Load() || d.closed.Load() {
		c.done(e)
		return
	}
	meta := encodeMeta(e)
	if meta == nil {
		if profkeys.On {
			profkeys.Count("winstub text disk: not written, no encoding", 0)
		}
		c.done(e)
		return
	}
	// An entry larger than the bound is taken when nothing else is queued: at most one such
	// entry is pinned at a time (ClickHouse's main text is one piece of 290 MB).
	if prev := d.queued.Add(int64(e.size)) - int64(e.size); prev != 0 && prev+int64(e.size) > diskQueueBytes {
		d.queued.Add(-int64(e.size))
		d.drops.Add(1)
		if profkeys.On {
			profkeys.Count("winstub text disk: write dropped, queue bytes", 0)
		}
		c.done(e)
		return
	}
	select {
	case d.q <- diskJob{e: e, c: c, meta: meta}:
	default:
		d.queued.Add(-int64(e.size))
		d.drops.Add(1)
		if profkeys.On {
			profkeys.Count("winstub text disk: write dropped, queue full", 0)
		}
		c.done(e)
	}
}

func (d *diskCache) run() {
	defer close(d.done)
	for {
		select {
		case j := <-d.q:
			d.handle(j)
		case <-d.stop:
			return
		}
	}
}

func (d *diskCache) handle(j diskJob) {
	switch {
	case j.flush != nil:
		close(j.flush)
	case j.use != 0:
		d.logUse(j.use, j.at)
	default:
		d.write(j)
	}
}

// flush waits until what is queued is written, at most until the deadline.
func (d *diskCache) flush(timeout time.Duration) {
	if d == nil || d.closed.Load() {
		return
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	ch := make(chan struct{})
	select {
	case d.q <- diskJob{flush: ch}:
	case <-t.C:
		return
	}
	select {
	case <-ch:
	case <-t.C:
	}
}

// close flushes (briefly), stops the writer and closes the files.
func (d *diskCache) close() {
	if d == nil || d.closed.Load() {
		return
	}
	d.flush(2 * time.Second)
	d.closed.Store(true)
	close(d.stop)
	select {
	case <-d.done:
		if d.cur != nil {
			d.cur.Close()
		}
		if d.ilog != nil {
			d.ilog.Close()
		}
		d.mu.Lock()
		for _, s := range d.segs {
			if s.rf != nil {
				s.rf.Close()
				s.rf = nil
			}
		}
		d.mu.Unlock()
	case <-time.After(time.Second):
	}
	diskCaches.Lock()
	diskCaches.l = slices.DeleteFunc(diskCaches.l, func(x *diskCache) bool { return x == d })
	diskCaches.Unlock()
}

// FlushTextCache writes what the text caches on disk have queued, for at most the
// timeout, at the engine's stop (ADR 0067): what is not written is patched again by
// the next start.
func FlushTextCache(timeout time.Duration) {
	diskCaches.Lock()
	l := slices.Clone(diskCaches.l)
	diskCaches.Unlock()
	deadline := time.Now().Add(timeout)
	for _, d := range l {
		d.flush(max(time.Until(deadline), time.Millisecond))
	}
}

// spaceOK says whether n more bytes leave the volume's free space above the space
// reserve of the mounts (ADR 0044), or diskMinFree if no mount has one.
func (d *diskCache) spaceOK(n int) bool {
	if now := time.Now(); now.Sub(d.freeAt) > time.Second {
		f, err := freeSpace(d.dir)
		if err != nil {
			return false
		}
		d.free, d.freeAt = f, now
	}
	keep := hostReserve()
	if keep == 0 {
		keep = diskMinFree
	}
	if d.free < uint64(n)+keep {
		return false
	}
	d.free -= uint64(n)
	return true
}

func readSection(h uintptr, dst []byte) error {
	v, err := call(pMapViewOfFile, h, fileMapRead, 0, 0, 0)
	if err != nil {
		return err
	}
	copy(dst, unsafe.Slice((*byte)(ptr(v)), len(dst)))
	pUnmapViewOfFile.Call(v)
	return nil
}

func (d *diskCache) drop(why string) {
	d.drops.Add(1)
	if profkeys.On {
		profkeys.Count("winstub text disk: write dropped, "+why, 0)
	}
}

// known says whether the index has the entry already (or enough of them with these bytes).
func (d *diskCache) known(k textKey, n int, sum [32]byte, bases [2]uint64) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	same := 0
	for _, r := range d.idx[k] {
		if r.n == n && r.sum == sum {
			if r.bases == bases {
				return true
			}
			same++
		}
	}
	return same >= maxSameBytes
}

// write stores one entry: the record in a segment, then its place in the log.
func (d *diskCache) write(j diskJob) {
	e := j.e
	defer j.c.done(e)
	defer d.queued.Add(-int64(e.size))
	if d.off.Load() {
		return
	}
	sum := e.sum
	if e.orig != nil {
		sum = chunkedSum(e.orig)
	}
	if d.known(e.key, e.n, sum, e.bases) {
		if profkeys.On {
			profkeys.Count("winstub text disk: not written, known", 0)
		}
		return
	}
	keyb := encodeKey(e.key)
	secs := e.after.sectionBytes()
	bodyLen := uint64(len(j.meta)) + secs
	if bodyLen >= diskMaxBody {
		d.drop("too large")
		return
	}
	recLen := 8 + len(keyb) + int(bodyLen) + 32
	d.mu.Lock()
	over := d.total+int64(recLen) > d.bound
	d.mu.Unlock()
	switch {
	case int64(recLen) > d.bound:
		d.drop("size bound")
		return
	case over && !d.evictFor(int64(recLen)):
		d.drop("size bound")
		return
	case !d.spaceOK(recLen):
		d.drop("disk space")
		return
	}
	t0 := qpc()
	f, seg, err := d.segment(recLen)
	if err != nil {
		d.drop("cannot create a segment: " + err.Error())
		return
	}
	off := seg.size
	copy(j.meta[diskSumOff:], sum[:])
	if err := d.writeRecord(f, e, keyb, j.meta, bodyLen); err != nil {
		// A torn record stays in the file (its MAC fails); the next one goes to a new segment.
		d.cur.Close()
		d.cur, d.curSeg = nil, nil
		d.drop("write failed")
		return
	}
	if profkeys.On {
		profkeys.Count("winstub text disk: segment write", qpc()-t0)
		profkeys.Count("winstub text disk: written (MB)", int64(recLen))
	}
	d.bytesWritten.Add(uint64(recLen))
	d.writes.Add(1)
	now := time.Now().Unix()
	ref := &diskRef{key: e.key, n: e.n, sum: sum, bases: e.bases, size: e.size, secs: secs, seg: seg.id, off: uint64(off), length: uint64(recLen), last: now}
	d.mu.Lock()
	seg.size += int64(recLen)
	seg.n++
	seg.last, seg.logged = now, now
	d.total += int64(recLen)
	var fresh []veneerSlot
	for _, sh := range e.after.shared {
		s := veneerSlot{key: veneerKey{addr: sh.w0, hash: sha256.Sum256(sh.window)}, va: sh.va, vlen: sh.vlen}
		id, ok := d.slotID[s]
		if !ok {
			id = uint32(len(d.slots))
			d.slots = append(d.slots, s)
			d.slotID[s] = id
			fresh = append(fresh, s)
		}
		ref.slots = append(ref.slots, id)
	}
	d.idx[e.key] = append(d.idx[e.key], ref)
	d.mu.Unlock()
	if d.ilog != nil {
		var out []byte
		if len(fresh) > 0 {
			out = d.appendIRec(out, irecSlots, d.slotsRec(fresh))
		}
		out = d.appendIRec(out, irecEntry, entryRec(ref))
		if n, err := d.ilog.Write(out); err != nil || n != len(out) {
			d.ilog.Close() // (a torn record: nothing may follow it)
			d.ilog = nil
			d.disable("the index cannot be written")
		}
	}
}

// writeRecord appends the record of e to f without building it in memory: the header,
// the key and the meta, then each section from a view of it in chunks, then the MAC
// over the digest computed on the way (the layout and the MAC are those of a record
// made whole).
func (d *diskCache) writeRecord(f *os.File, e *textEntry, keyb, meta []byte, bodyLen uint64) error {
	hdr := make([]byte, 8+len(keyb))
	binary.LittleEndian.PutUint32(hdr, uint32(len(keyb)))
	binary.LittleEndian.PutUint32(hdr[4:], uint32(bodyLen))
	copy(hdr[8:], keyb)
	if _, err := f.Write(hdr); err != nil {
		return err
	}
	bh := newBodyHash(bodyLen)
	bh.Write(meta)
	if _, err := f.Write(meta); err != nil {
		return err
	}
	for _, t := range e.after.texts {
		v, err := call(pMapViewOfFile, t.sec, fileMapRead, 0, 0, 0)
		if err != nil {
			return err
		}
		b := unsafe.Slice((*byte)(ptr(v)), t.size)
		for len(b) > 0 {
			c := b[:min(len(b), textChunk)]
			bh.Write(c)
			if _, err := f.Write(c); err != nil {
				pUnmapViewOfFile.Call(v)
				return err
			}
			b = b[len(c):]
		}
		pUnmapViewOfFile.Call(v)
	}
	m := d.entryMACDigest(keyb, bh.Sum(), bodyLen)
	_, err := f.Write(m[:])
	return err
}

// evictFor drops whole segments, the one unused the longest first (as at start) and
// never the one being written, until n more bytes fit the bound. It reports whether
// they do. The entries leave the index (later lookups miss; one that was reading the
// segment meanwhile ends as an unreadable file), and each is logged as dropped, so
// that no start brings a removed segment back.
func (d *diskCache) evictFor(n int64) bool {
	d.mu.Lock()
	var order []*diskSeg
	for _, s := range d.segs {
		if s != d.curSeg {
			order = append(order, s)
		}
	}
	slices.SortFunc(order, func(a, b *diskSeg) int {
		if c := cmpU64(uint64(a.last), uint64(b.last)); c != 0 {
			return c
		}
		return cmpU64(uint64(a.id), uint64(b.id))
	})
	gone := map[uint32]bool{}
	var files []string
	for _, s := range order {
		if d.total+n <= d.bound {
			break
		}
		gone[s.id] = true
		d.total -= s.size
		if s.rf != nil {
			s.rf.Close()
		}
		delete(d.segs, s.id)
		files = append(files, filepath.Join(d.dir, fmt.Sprintf("seg-%05d.bin", s.id)))
	}
	var dropped []*diskRef
	if len(gone) > 0 {
		for k, l := range d.idx {
			keep := l[:0]
			for _, r := range l {
				if gone[r.seg] {
					dropped = append(dropped, r)
				} else {
					keep = append(keep, r)
				}
			}
			if len(keep) == 0 {
				delete(d.idx, k)
			} else {
				d.idx[k] = keep
			}
		}
	}
	fits := d.total+n <= d.bound
	d.mu.Unlock()
	for _, f := range files {
		os.Remove(f) // (if a reader holds it: an orphan, removed at the next start)
	}
	if d.ilog != nil && len(dropped) > 0 {
		var out []byte
		for _, r := range dropped {
			w := &enc{}
			w.uv(uint64(r.seg))
			w.uv(r.off)
			out = d.appendIRec(out, irecDrop, w.b)
		}
		if _, err := d.ilog.Write(out); err != nil {
			d.ilog.Close()
			d.ilog = nil
			d.disable("the index cannot be written")
		}
	}
	if profkeys.On && len(files) > 0 {
		profkeys.Count("winstub text disk: segments dropped at run time (size bound)", int64(len(files)))
	}
	return fits
}

// segment returns the segment file to append n bytes to (a new one if the current is
// full; an entry larger than a segment has one to itself).
func (d *diskCache) segment(n int) (*os.File, *diskSeg, error) {
	if d.cur != nil && d.curSeg.size > 0 && d.curSeg.size+int64(n) > diskSegMax {
		d.cur.Close()
		d.cur, d.curSeg = nil, nil
	}
	if d.cur == nil {
		id := d.nextSeg
		path := filepath.Join(d.dir, fmt.Sprintf("seg-%05d.bin", id))
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, nil, err
		}
		d.nextSeg++
		d.cur = f
		d.curSeg = &diskSeg{id: id}
		d.mu.Lock()
		d.segs[id] = d.curSeg
		d.mu.Unlock()
	}
	return d.cur, d.curSeg, nil
}

func (d *diskCache) logUse(seg uint32, at int64) {
	if d.ilog == nil {
		return
	}
	w := &enc{}
	w.uv(uint64(seg))
	w.uv(uint64(at))
	if _, err := d.ilog.Write(d.appendIRec(nil, irecUse, w.b)); err != nil {
		d.ilog.Close()
		d.ilog = nil
	}
}

// ---- the lookup ----

// candidates returns the entries under k whose original text has n bytes.
func (d *diskCache) candidates(k textKey, n int) []*diskRef {
	d.mu.Lock()
	defer d.mu.Unlock()
	var l []*diskRef
	for _, r := range d.idx[k] {
		if r.n == n {
			l = append(l, r)
		}
	}
	return l
}

// nearest says which part of k no entry in the index matches (diagnostics of a miss).
func (d *diskCache) nearest(k textKey) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	best := "nothing alike"
	for x := range d.idx {
		rng := x.region == k.region && x.lo == k.lo && x.hi == k.hi
		switch {
		case x.hist == k.hist && rng && x.data == k.data:
			return "the key, other text length"
		case x.hist == k.hist && rng:
			best = "history and range, other data ranges"
		case rng && x.data == k.data && best != "history and range, other data ranges":
			best = "range and data ranges, other history"
		case x.hist == k.hist && best == "nothing alike":
			best = "history, other range"
		}
	}
	return best
}

// dropRef forgets an entry (in this run; the log is compacted at the next start).
func (d *diskCache) dropRef(r *diskRef) {
	d.mu.Lock()
	d.idx[r.key] = slices.DeleteFunc(d.idx[r.key], func(x *diskRef) bool { return x == r })
	if len(d.idx[r.key]) == 0 {
		delete(d.idx, r.key)
	}
	d.mu.Unlock()
}

// segFile returns the read handle of a segment, or nil if it cannot be opened.
func (d *diskCache) segFile(id uint32) *os.File {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.segs[id]
	if s == nil || s.bad {
		return nil
	}
	if s.rf == nil {
		f, err := os.Open(filepath.Join(d.dir, fmt.Sprintf("seg-%05d.bin", id)))
		if err != nil {
			s.bad = true // (locked, quarantined or gone: a miss)
			return nil
		}
		s.rf = f
	}
	return s.rf
}

func (d *diskCache) touchSeg(id uint32) {
	now := time.Now().Unix()
	d.mu.Lock()
	s := d.segs[id]
	log := false
	if s != nil {
		s.last = now
		if now-s.logged >= diskUseEvery {
			s.logged, log = now, true
		}
	}
	d.mu.Unlock()
	if log {
		select {
		case d.q <- diskJob{use: id, at: now}:
		default:
		}
	}
}

// load reads and checks the entry ref names, for the lookup of keyb.
//
// The key and the meta are read into the heap and parsed (nothing is created from
// them yet: they are not trusted); each text section is then created, empty, and filled
// from the file in chunks while the record's digest is computed. Only when the MAC over
// the whole record has passed, and the key is the one looked up, are the veneers held
// and the entry returned: until then the sections are held by this function alone (no
// address space maps them, nothing relocates or inserts them), and every failure
// closes them. A record whose meta does not parse, or that the index does not describe,
// is read whole (loadWhole), which tells a damaged record from a bad one.
func (d *diskCache) load(ref *diskRef, keyb []byte) (*textEntry, int) {
	f := d.segFile(ref.seg)
	if f == nil {
		return nil, refRead
	}
	unreadable := func() (*textEntry, int) {
		d.mu.Lock()
		if s := d.segs[ref.seg]; s != nil {
			s.bad = true
		}
		d.mu.Unlock()
		return nil, refRead
	}
	if ref.secs == 0 {
		return d.loadWhole(f, ref, keyb)
	}
	var hdr [8]byte
	if _, err := f.ReadAt(hdr[:], int64(ref.off)); err != nil {
		return unreadable()
	}
	kl, bl := uint64(binary.LittleEndian.Uint32(hdr[:])), uint64(binary.LittleEndian.Uint32(hdr[4:]))
	if 8+kl+bl+32 != ref.length || bl < ref.secs || bl-ref.secs > 1<<30 || kl > 1<<20 {
		return d.loadWhole(f, ref, keyb)
	}
	metaLen := bl - ref.secs
	head := make([]byte, kl+metaLen)
	if _, err := f.ReadAt(head, int64(ref.off)+8); err != nil {
		return unreadable()
	}
	rk, meta := head[:kl], head[kl:]
	e, total, rest, _ := parseMeta(meta)
	if e == nil || len(rest) != 0 || total != ref.secs {
		return d.loadWhole(f, ref, keyb)
	}
	bh := newBodyHash(bl)
	bh.Write(meta)
	pos := int64(ref.off) + 8 + int64(kl+metaLen)
	texts := e.after.texts
	for i := range texts {
		t := &texts[i]
		h, view, err := createEmptySection(t.size)
		if err != nil {
			e.closeSections(i)
			return nil, refSection
		}
		b := unsafe.Slice((*byte)(ptr(view)), t.size)
		for len(b) > 0 {
			c := b[:min(len(b), textChunk)]
			if _, err := f.ReadAt(c, pos); err != nil {
				pUnmapViewOfFile.Call(view)
				pCloseHandle.Call(h)
				e.closeSections(i)
				return unreadable()
			}
			bh.Write(c)
			pos += int64(len(c))
			b = b[len(c):]
		}
		pUnmapViewOfFile.Call(view)
		t.sec, t.id = h, privIDs.Add(1)
	}
	var mac [32]byte
	if _, err := f.ReadAt(mac[:], pos); err != nil {
		e.closeSections(len(texts))
		return unreadable()
	}
	d.bytesRead.Add(ref.length)
	if profkeys.On {
		profkeys.Count("winstub text disk: read (MB)", int64(ref.length))
	}
	if want := d.entryMACDigest(rk, bh.Sum(), bl); !hmac.Equal(want[:], mac[:]) {
		e.closeSections(len(texts))
		return nil, refMAC
	}
	if !slices.Equal(rk, keyb) {
		e.closeSections(len(texts))
		return nil, refKey
	}
	if why := e.holdVeneers(&d.p.veneers); why != "" {
		e.closeSections(len(texts))
		return nil, refVeneer
	}
	return e, -1
}

// createEmptySection creates a section of n bytes and maps it for writing; the caller
// unmaps the view.
func createEmptySection(n uint64) (h, view uintptr, err error) {
	h, err = call(pCreateMapping, ^uintptr(0), 0, pageExecRW, uintptr(n>>32), uintptr(n&0xFFFFFFFF), 0)
	if err != nil {
		return 0, 0, err
	}
	if view, err = call(pMapViewOfFile, h, fileMapWrite, 0, 0, 0); err != nil {
		pCloseHandle.Call(h)
		return 0, 0, err
	}
	return h, view, nil
}

// loadWhole reads the whole record into the heap, checks it, then parses it.
func (d *diskCache) loadWhole(f *os.File, ref *diskRef, keyb []byte) (*textEntry, int) {
	buf := make([]byte, ref.length)
	if _, err := f.ReadAt(buf, int64(ref.off)); err != nil {
		d.mu.Lock()
		if s := d.segs[ref.seg]; s != nil {
			s.bad = true
		}
		d.mu.Unlock()
		return nil, refRead
	}
	d.bytesRead.Add(uint64(len(buf)))
	if profkeys.On {
		profkeys.Count("winstub text disk: read (MB)", int64(len(buf)))
	}
	if len(buf) < 8+32 {
		return nil, refParse
	}
	kl, bl := uint64(binary.LittleEndian.Uint32(buf)), uint64(binary.LittleEndian.Uint32(buf[4:]))
	if 8+kl+bl+32 != uint64(len(buf)) {
		return nil, refParse
	}
	rk, body, mac := buf[8:8+kl], buf[8+kl:8+kl+bl], buf[8+kl+bl:]
	if want := d.entryMAC(rk, body); !hmac.Equal(want[:], mac) {
		return nil, refMAC
	}
	if !slices.Equal(rk, keyb) {
		return nil, refKey
	}
	e, why := decodeEntry(body, &d.p.veneers)
	switch why {
	case "":
		return e, -1
	case "veneer":
		return nil, refVeneer
	case "section":
		return nil, refSection
	}
	return nil, refParse
}

// diskLookup is textLookup's second chance: the entry under k for content, from the
// cache on disk, inserted into the memory cache (its bound applies) and returned with
// one user, or nil. The caller holds as.mu; the cache's lock is not held.
func (c *textCache) diskLookup(k textKey, content []byte, want [2]uint64, sum *lazySum) *textEntry {
	d := c.disk
	if d.off.Load() {
		return nil
	}
	refs := d.candidates(k, len(content))
	if len(refs) == 0 {
		d.misses.Add(1)
		if profkeys.On {
			profkeys.Count("winstub text disk: miss, key not in the index", 0)
			profkeys.Count("winstub text disk: miss, nearest in the index: "+d.nearest(k), 0)
		}
		return nil
	}
	t0 := qpc()
	cs := sum.of(content)
	slices.SortStableFunc(refs, func(a, b *diskRef) int { return cmpBool(b.bases == want, a.bases == want) })
	keyb := encodeKey(k)
	for _, ref := range refs {
		if ref.sum != cs {
			continue
		}
		e, why := d.load(ref, keyb)
		if e == nil {
			d.refuse(why, ref)
			continue
		}
		if e.sum != cs || e.n != len(content) {
			e.release()
			d.refuse(refParse, ref)
			continue
		}
		e.key = k
		fp := c.fingerprint(content)
		c.mu.Lock()
		c.initLocked()
		for _, x := range c.m[k] { // (loaded by another address space meanwhile)
			if x.n == e.n && x.histAfter == e.histAfter && x.bases == e.bases {
				x.users++
				c.mu.Unlock()
				e.release()
				d.hits.Add(1)
				return x
			}
		}
		e.users = 1
		c.insertLocked(e, fp)
		c.mu.Unlock()
		d.hits.Add(1)
		d.touchSeg(ref.seg)
		if profkeys.On {
			profkeys.Count("winstub text disk: hit", qpc()-t0)
		}
		return e
	}
	d.misses.Add(1)
	if profkeys.On {
		profkeys.Count("winstub text disk: miss, key in the index", qpc()-t0)
	}
	return nil
}
