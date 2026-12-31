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
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/maphash"
	"log"
	"math"
	"runtime/debug"
	"slices"
	"sort"
	"sync"
	"time"
	"unsafe"

	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/x86asm"
	"gvisor.dev/gvisor/pkg/sentry/profkeys"
)

// siteStats counts what the scanner found and did.
type siteStats struct {
	pairs     int // 0f 05 byte pairs in the scanned range
	syscalls  int // decoded SYSCALL instructions
	imm       int // mov $imm32,%eax|%rax; syscall -> jmp *slot
	reloc     int // any other site -> jump to a per-site veneer
	ud2       int // left as ud2 (debugger path)
	fs        int // %fs instructions rewritten into veneers
	fsUD2     int // %fs instructions left as ud2 (the debugger runs them)
	fsBad     int // %fs instructions in an encoding that cannot be rewritten
	fsNative  int // %fs instructions kept native: a lost base faults there (fsFaultsWithoutBase, fsRelaxedFaults, fsGotFaults)
	gsInPlace int // %gs calls and jumps rewritten in place (a trampoline; ADR 0086)
	gsUD2     int // %gs instructions left to the debugger (ud2)
	fsLeft    int // %fs instructions left as they are: data-like bytes in code no FDE covers (looksLikeData)
	sysLeft   int // syscall instructions left as they are, likewise
}

// claims records the byte ranges (offsets in the scanned code) patches have
// taken, so that a later patch does not displace bytes an earlier one rewrote.
type claims struct {
	l     []rng
	fixed []rng // bytes that must stay as they are (checked in full)
	noFS  []rng // code no FDE covers, where a table may sit (sorted, disjoint; a large library has thousands)

	// walked: the piece is lazy file text and only the runs in reach (sorted) are
	// code that can run: no window covers a byte outside them (unsureCtx.reach).
	walked bool
	reach  []rng

	// The window of a patch must stay inside [zlo,zhi): the unsure range that holds
	// the site, or for a site in covered code the gap between unsure ranges, so that
	// no patch rewrites bytes of a table. Set per site by setZone.
	zlo, zhi int
}

// setZone sets the zone of a site starting at off and reports whether it is in
// an unsure range.
func (c *claims) setZone(off int) bool {
	i := sort.Search(len(c.noFS), func(i int) bool { return int(c.noFS[i].hi) > off })
	c.zlo, c.zhi = 0, math.MaxInt
	if i < len(c.noFS) && int(c.noFS[i].lo) <= off {
		c.zlo, c.zhi = int(c.noFS[i].lo), int(c.noFS[i].hi)
		return true
	}
	if i < len(c.noFS) {
		c.zhi = int(c.noFS[i].lo)
	}
	if i > 0 {
		c.zlo = int(c.noFS[i-1].hi)
	}
	return false
}

func (c *claims) add(lo, hi int) { c.l = append(c.l, rng{uint64(lo), uint64(hi)}) }

func (c *claims) taken(lo, hi int) bool {
	if lo < c.zlo || hi > c.zhi || c.walked && !inRuns(c.reach, lo, hi) {
		return true
	}
	for _, f := range c.fixed {
		if int(f.lo) < hi && lo < int(f.hi) {
			return true
		}
	}
	for i := len(c.l) - 1; i >= 0 && i >= len(c.l)-32; i-- {
		if int(c.l[i].lo) < hi && lo < int(c.l[i].hi) {
			return true
		}
	}
	return false
}

func (c *claims) inFixed(off int) bool {
	for _, f := range c.fixed {
		if int(f.lo) <= off && off < int(f.hi) {
			return true
		}
	}
	return false
}

// scanCache remembers scan results by content: the same library text is mapped
// again by every process. An entry keeps the original bytes and a hit must match
// them exactly; the hash only finds the candidates. (A cryptographic hash of the
// whole text cost more than the scan it saved on CPUs without SHA instructions,
// 13 to 18 ms for a 1.5 MB busybox on the development VM.)
type scanCache struct {
	mu    sync.Mutex
	seed  maphash.Seed
	m     map[uint64][]*scanEntry
	bytes int // original bytes kept
}

type scanEntry struct {
	code   []byte
	from   int
	wantFS fsWant
	stops  []int
	r      *scanResult
}

// scanCacheBytes bounds the original bytes the cache keeps; past it, it starts over.
const scanCacheBytes = 256 << 20

// scan scans code, starting at offset from (1 when the first byte is the second
// half of a syscall instruction that begins in the previous range), with the forced
// decoder boundaries stops (scanText).
func (c *scanCache) scan(code []byte, from int, wantFS fsWant, stops []int) *scanResult {
	c.mu.Lock()
	if c.m == nil {
		c.seed = maphash.MakeSeed()
		c.m = map[uint64][]*scanEntry{}
	}
	seed := c.seed
	c.mu.Unlock()
	key := maphash.Bytes(seed, code)
	c.mu.Lock()
	for _, e := range c.m[key] {
		if e.from == from && e.wantFS == wantFS && slices.Equal(e.stops, stops) && bytes.Equal(e.code, code) {
			c.mu.Unlock()
			return e.r
		}
	}
	c.mu.Unlock()
	r := scanTextWant(code, from, wantFS, stops)
	if len(code) >= releaseAfterScan {
		releaseHeapSoon()
	}
	e := &scanEntry{code: append([]byte(nil), code...), from: from, wantFS: wantFS, stops: slices.Clone(stops), r: r}
	c.mu.Lock()
	if c.bytes+len(code) > scanCacheBytes {
		c.m, c.bytes = map[uint64][]*scanEntry{}, 0
	}
	c.m[key] = append(c.m[key], e)
	c.bytes += len(code)
	c.mu.Unlock()
	return r
}

// A scan leaves garbage (the target bitmap, the decoder's own; before the
// one-pass sweep of ADR 0027 about 40 bytes per byte of code), and the Go runtime
// keeps freed heap for minutes (docs/results/1v-engine-memory.md). A scan
// of at least releaseAfterScan bytes returns the free heap to Windows a second
// later, at most once per second.
const releaseAfterScan = 1 << 20

var heapRelease struct {
	mu      sync.Mutex
	pending bool
}

func releaseHeapSoon() {
	heapRelease.mu.Lock()
	defer heapRelease.mu.Unlock()
	if heapRelease.pending {
		return
	}
	heapRelease.pending = true
	time.AfterFunc(time.Second, func() {
		heapRelease.mu.Lock()
		heapRelease.pending = false
		heapRelease.mu.Unlock()
		debug.FreeOSMemory()
	})
}

// siteInfo remembers a patched `mov $imm,%eax; syscall` site so that scanning the
// same text again (an mprotect back to read-execute rescans) reuses its table entry.
type siteInfo struct {
	nr    uint32
	entry uint64
}

// areaWrite writes into the low stub area (trap table, veneers).
func (as *addressSpace) areaWrite(addr uint64, b []byte) {
	if !as.areaCommit(addr, uint64(len(b))) {
		return // (out of host commit: the address space is dead, nothing runs this code)
	}
	copy(unsafe.Slice((*byte)(as.areaPtr(addr)), len(b)), b)
	as.jotArea(addr, len(b))
}

// The sites in the first zone bytes after the context get only the safe patch:
// zoneNoContext when nothing is known about the bytes below, zoneContext when the
// decoder started in the original tail of the range below.
const (
	zoneNoContext = 48
	zoneContext   = 8
)

// patchCode rewrites every syscall instruction in code (the bytes that will be
// mapped at base) before any of it can execute:
//   - `mov $imm32,%eax|%rax; syscall` becomes `jmp *slot` through the trap table;
//   - any other site becomes `jmp rel32` (or `jmp *slot` when the veneer is out of
//     rel32 reach) to a per-site veneer holding the displaced instructions (copied
//     unchanged) around a jump into the trampoline;
//   - a site that cannot be patched becomes ud2 (the debugger path).
//
// Bookkeeping for restarts and ud2 sites goes to as.restartAt and as.ud2Sites.
// The caller holds as.mu.
//
// keep lists byte ranges that are already patched and stay so (a re-patch of the start
// of a range, see reseam); the sites inside are left alone and no patch overlaps them.
// u describes the unsure ranges of the piece in code (unsureCtx).
func (as *addressSpace) patchCode(code []byte, base uint64, from, skip, zone, stop int, keep []rng, u unsureCtx) (siteStats, *scanResult) {
	var st siteStats
	t0 := qpc()
	scan := as.p.scans.scan(code, from, as.p.fsWant(), u.stops(len(code)))
	as.lastScanNS = qpc() - t0
	as.scanNS += as.lastScanNS
	st.pairs = scan.pairs
	cl := claims{fixed: keep, noFS: u.r, zhi: math.MaxInt, walked: u.walked, reach: u.reach}
	if skip > 0 {
		cl.add(0, skip) // context bytes of the range below: decoded, never patched
	}
	if stop < len(code) {
		cl.add(stop, len(code)) // an instruction that continues in the next piece (splitFSAt)
	}
	// Sites in the unsure ranges (no FDE covers them: OpenSSL's tables sit there)
	// whose surroundings look like data stay as they are, in every mode, and no
	// window covers them (they join keep). A real %fs instruction there faults and
	// the debugger runs it (fsFault); a real syscall dies on the tripwire. The
	// others are patched like any site, with windows inside their unsure range.
	//
	// A range that reaches the start or the end of the piece may go on in the piece
	// below or above (or only seem to: a range that really starts or ends there looks
	// the same, and counts as cut, the conservative choice for a table). Its bytes
	// there are context too: the original tail of the piece below is at the start of
	// code, and the original head of the piece above, when it is mapped, is read
	// after the end for the judgement (dataAround). A side with fewer than
	// dataWindow bytes left is a cut side.
	ownFixed := false
	// Lazy file text: a site that no reached instruction covers is left as it is,
	// and no window covers it. Lazy anonymous text: so is every %fs and %gs site (ADR 0053).
	for i := 0; (u.walked || u.anon) && i < len(scan.sites); i++ {
		site := &scan.sites[i]
		if !u.walked && !site.fs {
			continue
		}
		n := 2
		if site.fs {
			n = site.win[site.s].n
		}
		if site.off < skip || site.off >= stop || cl.inFixed(site.off) || u.walked && inRuns(u.reach, site.off, site.off+n) {
			continue
		}
		if !ownFixed {
			cl.fixed, ownFixed = slices.Clone(cl.fixed), true // (keep is the caller's)
		}
		cl.fixed = append(cl.fixed, rng{uint64(site.off), uint64(site.off + n)})
		debugf("site %#x left: no reached instruction covers it, or %%fs in anonymous text (fs %v)", base+uint64(site.off), site.fs)
		if site.fs && hasGSPrefix(code[site.off:site.off+n]) {
			// (anonymous text may hold data, e.g. the vDSO's symbol tables: a 0x65 byte
			// there decodes as a %gs instruction, and a rewrite would corrupt the data)
			if u.walked {
				as.gsLeftNote(gsLeftWalk, base+uint64(site.off), "lazy file text the flow of the code did not reach")
			} else {
				as.gsLeftNote(gsLeftAnon, base+uint64(site.off), "lazy anonymous text")
			}
		}
		if site.fs {
			st.fsLeft++
		} else {
			st.sysLeft++
		}
	}
	var look []byte // code and the head of the piece above, made when a site needs it
	for i := range scan.sites {
		site := &scan.sites[i]
		if site.off < skip || site.off >= stop || cl.inFixed(site.off) || !cl.setZone(site.off) {
			continue
		}
		n := 2
		if site.fs {
			n = site.win[site.s].n
		}
		buf, zlo, zhi := code, cl.zlo, cl.zhi
		cutLo := zlo <= u.lo
		if cutLo {
			zlo = 0
		}
		cutHi := zhi >= u.hi && u.hi <= len(code)
		if cutHi && len(u.above) > 0 {
			if look == nil {
				look = append(slices.Clone(code), u.above[:min(len(u.above), dataWindow+16)]...)
			}
			buf, zhi = look, len(look)
		}
		if !dataAround(buf, zlo, zhi, site.off, site.off+n, cutLo, cutHi, site.fs) {
			continue
		}
		if !ownFixed {
			cl.fixed, ownFixed = slices.Clone(cl.fixed), true // (keep is the caller's)
		}
		cl.fixed = append(cl.fixed, rng{uint64(site.off), uint64(site.off + n)})
		debugf("site %#x left: data-like bytes around it (fs %v)", base+uint64(site.off), site.fs)
		if site.fs && hasGSPrefix(code[site.off:site.off+n]) {
			as.gsLeftNote(gsLeftData, base+uint64(site.off), "data-like bytes around it")
		}
		if site.fs {
			st.fsLeft++
		} else {
			st.sysLeft++
		}
		if profkeys.On {
			profkeys.Count("winstub site: left, data-like bytes outside the file's FDEs", 0)
		}
	}
	if as.gsKnownCode(code, base, skip, stop, scan, &cl, &ownFixed, &st, u) {
		ownFixed = true
	}
	for i := range scan.sites {
		site := &scan.sites[i]
		if site.off < skip || site.off >= stop || cl.inFixed(site.off) {
			continue
		}
		cl.setZone(site.off)
		win, tgt := site.win[:site.n], site.tgt[:site.n]
		// A range may begin in the middle of an instruction (the text is mapped
		// in pieces); the decoder needs a few instructions to find the real
		// boundaries, so the sites there only get the safe patch (ud2).
		unsure := site.off < skip+zone
		if site.fs {
			if x := site.win[site.s]; !as.p.fsRewrite && (fsFaultsWithoutBase(code[x.off:x.off+x.n]) ||
				site.s > 0 && !site.tgt[site.s] && site.win[site.s-1].off+site.win[site.s-1].n == x.off &&
					fsRelaxedFaults(code[site.win[site.s-1].off:x.off], code[x.off:x.off+x.n]) ||
				!unsure && len(u.tls) > 0 && fsGotFaults(win, tgt, site.s, code[x.off:x.off+x.n], u.isTLSSlot)) {
				st.fsNative++ // (stays native; a window may copy it as it is)
				continue
			}
			pads := scan.pads
			if u.walked || u.anon {
				pads = nil // (lazy text: what decodes as padding may be bytes no code reaches, and branches come from pages not seen)
			}
			as.patchFS(code, base, site, &cl, &st, unsure, pads)
			continue
		}
		st.syscalls++
		if unsure {
			as.ud2At(code, base, site.off, &st)
			continue
		}
		if as.patchImm(code, base, win, site.s, tgt, &cl, &st) {
			continue
		}
		if as.patchReloc(code, base, win, site.s, tgt, &cl, &st) {
			continue
		}
		as.ud2At(code, base, site.off, &st)
		debugf("ud2 site %#x", base+uint64(site.off))
	}
	return st, scan
}

// fsWant is which %fs sites the patcher needs from a scan.
func (p *Platform) fsWant() fsWant {
	switch {
	case p.fsRewrite:
		return fsAll
	case p.fsVeneers:
		return fsUnproven
	}
	return fsNone
}

// ud2At is the safe patch of the syscall at code[off]: ud2, which the debugger turns
// into the system call (ud2Sites).
func (as *addressSpace) ud2At(code []byte, base uint64, off int, st *siteStats) {
	code[off], code[off+1] = 0x0F, 0x0B
	as.ud2Sites[base+uint64(off)] = true
	as.jot(mUD2, base+uint64(off))
	st.ud2++
}

func (as *addressSpace) newSlot() (idx uint64, ok bool) {
	if as.nsites >= stubasm.MaxSites {
		return 0, false
	}
	idx = uint64(as.nsites)
	as.nsites++
	return idx, true
}

func (as *addressSpace) patchImm(code []byte, base uint64, list []ins, s int, tgt []bool, cl *claims, st *siteStats) bool {
	x := list[s]
	a := base + uint64(x.off)
	if s == 0 || list[s-1].off+list[s-1].n != x.off || tgt[s] || list[s-1].op != x86asm.MOV {
		return false
	}
	pv := list[s-1]
	if cl.taken(pv.off, x.off+x.n) {
		return false
	}
	pc := code[pv.off : pv.off+pv.n]
	var sysno uint32
	kind := 0
	if pv.n == 5 && pc[0] == 0xB8 {
		kind, sysno = 32, binary.LittleEndian.Uint32(pc[1:])
	} else if pv.n == 7 && pc[0] == 0x48 && pc[1] == 0xC7 && pc[2] == 0xC0 {
		kind, sysno = 64, binary.LittleEndian.Uint32(pc[3:])
	} else {
		return false
	}
	var idx, entry uint64
	if si, ok := as.siteCache[a]; ok && si.nr == sysno {
		entry = si.entry
		idx = (entry - stubasm.TrapCode) / stubasm.EntrySize
	} else {
		var ok bool
		if idx, ok = as.newSlot(); !ok {
			return false
		}
		entry = stubasm.TrapCode + stubasm.EntrySize*idx
		var e []byte
		if sysno == sysGetcpu && kind == 32 && isVDSOGetcpu(code, pv.off) {
			// The vDSO's getcpu is a bare syscall: answer it in the stub.
			as.absAt = append(as.absAt, absRec{entry + 2, regionOf(a)})
			e = append(e, 0x48, 0xB9)
			e = binary.LittleEndian.AppendUint64(e, a+2) // movabs $ret,%rcx
			e = append(e, 0xE9)                          // jmp rel32 to GetcpuCode
			e = binary.LittleEndian.AppendUint32(e, uint32(int32(int64(stubasm.StubCode+stubasm.OffGetcpu)-int64(entry+uint64(len(e))+4))))
		} else {
			as.absAt = append(as.absAt, absRec{entry + 7, regionOf(a)})
			e = []byte{0xB8}
			e = binary.LittleEndian.AppendUint32(e, sysno)
			e = append(e, 0x48, 0xB9)
			e = binary.LittleEndian.AppendUint64(e, a+2)
			e = append(e, 0x49, 0xBB)
			e = binary.LittleEndian.AppendUint64(e, stubasm.StubCode+stubasm.OffTramp)
			e = append(e, 0x41, 0xFF, 0xE3)
		}
		as.areaWrite(entry, e)
		as.areaWrite(stubasm.TrapPtrs+8*idx, binary.LittleEndian.AppendUint64(nil, entry))
		as.siteCache[a] = siteInfo{sysno, entry}
		as.jot(mSite, a)
	}
	j := []byte{0xFF, 0x24, 0x25}
	j = binary.LittleEndian.AppendUint32(j, uint32(stubasm.TrapPtrs+8*idx))
	if kind == 64 {
		j = append(j, 0x90, 0x90)
	}
	copy(code[pv.off:], j)
	// The Sentry restarts an interrupted syscall by moving the instruction pointer
	// back by 2 (to the syscall instruction, now the middle of the jump): send it to
	// the table entry instead, which re-enters the trampoline with the number.
	as.restartAt[a] = entry
	as.jot(mRestart, a)
	debugf("imm site %#x: syscall %d via entry %#x", a, sysno, entry)
	cl.add(pv.off, x.off+x.n)
	st.imm++
	return true
}

const sysGetcpu = 309

// vdsoGetcpu is the whole getcpu function of the Sentry's vDSO
// (pkg/sentry/loader/vdsodata): endbr64; mov $309,%eax; syscall; cltq; ret.
var vdsoGetcpu = []byte{0xF3, 0x0F, 0x1E, 0xFA, 0xB8, 0x35, 0x01, 0x00, 0x00, 0x0F, 0x05, 0x48, 0x98, 0xC3}

// isVDSOGetcpu reports whether the mov at off in code is the one of the vDSO's getcpu.
// Only that site is answered in the stub: a getcpu syscall elsewhere keeps its
// system-call semantics (EFAULT for a bad pointer, flags preserved).
func isVDSOGetcpu(code []byte, off int) bool {
	return off >= 4 && off-4+len(vdsoGetcpu) <= len(code) && bytes.Equal(code[off-4:off-4+len(vdsoGetcpu)], vdsoGetcpu)
}

// patchReloc patches a site that is not `mov $imm,%eax; syscall`: the smallest
// window of whole instructions around the syscall in which no instruction except
// the first is a branch target and every instruction can be copied, becomes a jump
// to a veneer.
func (as *addressSpace) patchReloc(code []byte, base uint64, list []ins, s int, tgt []bool, cl *claims, st *siteStats) bool {
	contig := func(i int) bool { return i > 0 && list[i-1].off+list[i-1].n == list[i].off }
	x := list[s]
	a := base + uint64(x.off)
	va := as.vcur
	near := func(from uint64) bool {
		rel := int64(va) - int64(from+5)
		return rel >= -1<<31 && rel < 1<<31
	}
	minLen := 5
	if !near(a) {
		minLen = 7 // out of rel32 reach: jmp *abs32 through a table slot
	}
	// The best window ends with the syscall itself (nothing displaced after it):
	// the syscall then returns into the original text, which is the same in every
	// address space. Only if no such window exists, instructions after the syscall
	// are displaced and the return address is inside the veneer.
	search := func(maxPost int) (bestA, bestB, bestL int) {
		bestA, bestB, bestL = -1, -1, 1<<30
		for ia := s; ia >= 0 && ia >= s-3; ia-- {
			if ia < s && !contig(ia+1) {
				break
			}
			for ib := s; ib < len(list) && ib <= s+maxPost; ib++ {
				if ib > s && !contig(ib) {
					break
				}
				l := list[ib].off + list[ib].n - list[ia].off
				if l < minLen {
					continue
				}
				ok := !cl.taken(list[ia].off, list[ib].off+list[ib].n)
				for k := ia; ok && k <= ib; k++ {
					c := list[k].cls
					if c == clsFS || c == clsFSBad {
						if x := list[k]; !hasGSPrefix(code[x.off:x.off+x.n]) && (!as.p.fsVeneers || !as.p.fsRewrite && fsFaultsWithoutBase(code[x.off:x.off+x.n])) {
							c = clsOK // natively an %fs instruction that cannot hit mapped memory is copied as it is
						}
					}
					if k != s && (c != clsOK && !(c == clsLastOnly && k == ib)) {
						ok = false
						break
					}
					if k > ia && tgt[k] {
						ok = false
						break
					}
				}
				if ok && l < bestL {
					bestA, bestB, bestL = ia, ib, l
				}
			}
		}
		return
	}
	bestA, bestB, bestL := search(0)
	if debugEnabled {
		var ss []int
		for k := range list {
			ss = append(ss, list[k].off, list[k].n)
		}
		debugf("reloc site %#x: list(off,n) %v s=%d window %d..%d len %d (taken: %v)", base+uint64(x.off), ss, s, bestA, bestB, bestL, cl.l)
		debugf("reloc site %#x bytes % x", base+uint64(x.off), code[list[0].off:list[len(list)-1].off+list[len(list)-1].n])
	}
	if bestA < 0 {
		bestA, bestB, bestL = search(3)
	}
	if bestA < 0 {
		return false
	}
	w0 := base + uint64(list[bestA].off)
	wEnd := w0 + uint64(bestL)
	var pre, post []byte
	for k := bestA; k < s; k++ {
		pre = append(pre, code[list[k].off:list[k].off+list[k].n]...)
	}
	for k := s + 1; k <= bestB; k++ {
		post = append(post, code[list[k].off:list[k].off+list[k].n]...)
	}
	// A veneer with displaced instructions after the syscall is where the
	// syscall returns to, and a forked child resumes there: it is placed at an
	// address that depends only on the site, the same in every address space.
	// Veneers without them are only entered from the text, and need no such
	// promise.
	vlen := uint64(len(pre)+23+len(post)+23+15) &^ 15
	var sv *sharedVen
	if len(post) > 0 {
		sv = as.sharedVeneer(w0, code[list[bestA].off:list[bestA].off+bestL], vlen)
		if sv == nil {
			return false
		}
		va = sv.va
		if profkeys.On {
			profkeys.Count("winstub syscall site: shared veneer", 0)
		}
	} else {
		vlen = uint64(len(pre)+23+15) &^ 15
		if va+vlen > as.ftop {
			return false
		}
	}
	var j []byte
	var slot uint64
	if minLen == 5 {
		if !near(w0) {
			return false
		}
		j = []byte{0xE9}
		j = binary.LittleEndian.AppendUint32(j, uint32(int32(int64(va)-int64(w0+5))))
		as.relAt = append(as.relAt, relRec{w0 + 1, va})
	} else {
		idx, ok := as.newSlot()
		if !ok {
			return false
		}
		slot = stubasm.TrapPtrs + 8*idx
		as.areaWrite(slot, binary.LittleEndian.AppendUint64(nil, va))
		j = []byte{0xFF, 0x24, 0x25}
		j = binary.LittleEndian.AppendUint32(j, uint32(stubasm.TrapPtrs+8*idx))
	}
	for len(j) < bestL {
		j = append(j, 0x90)
	}
	postAddr := va + uint64(len(pre)) + 23
	if len(post) == 0 {
		postAddr = wEnd
	}
	v := append([]byte(nil), pre...)
	v = append(v, 0x48, 0xB9) // movabs $post,%rcx
	v = binary.LittleEndian.AppendUint64(v, postAddr)
	v = append(v, 0x49, 0xBB) // movabs $tramp,%r11
	v = binary.LittleEndian.AppendUint64(v, stubasm.StubCode+stubasm.OffTramp)
	v = append(v, 0x41, 0xFF, 0xE3) // jmp *%r11
	if len(post) > 0 {
		v = append(v, post...)
		v = append(v, 0x49, 0xBB) // movabs $end,%r11
		v = binary.LittleEndian.AppendUint64(v, wEnd)
		v = append(v, 0x41, 0xFF, 0xE3)
	}
	as.areaWrite(va, v)
	// What a relocated copy of this patch must change (textreloc_windows.go).
	r := regionOf(w0)
	if len(post) == 0 {
		as.vcur += vlen
		as.absAt = append(as.absAt, absRec{va + uint64(len(pre)) + 2, r})
	} else {
		as.absAt = append(as.absAt, absRec{va + uint64(len(pre)) + 23 + uint64(len(post)) + 2, r})
		as.shared = append(as.shared, sharedRec{w0: w0, va: va, vlen: vlen, v: sv, post: va + uint64(len(pre)) + 2, slot: slot,
			window: append([]byte(nil), code[list[bestA].off:list[bestA].off+bestL]...)})
	}
	copy(code[list[bestA].off:], j)
	// A restarted syscall re-enters the trampoline from the veneer; the registers
	// before the syscall (rax in particular) are restored by the Sentry.
	as.restartAt[postAddr-2] = va + uint64(len(pre))
	as.jot(mRestart, postAddr-2)
	cl.add(list[bestA].off, list[bestA].off+bestL)
	st.reloc++
	return true
}

// The kinds of %gs instruction left as it is (gsLeftNote).
const (
	gsLeftData    = iota // data-like bytes around it (dataAround)
	gsLeftWalk           // lazy file text no reached instruction covers (ADR 0051)
	gsLeftAnon           // lazy anonymous text (ADR 0053): it may hold data
	gsLeftInvalid        // an encoding no CPU runs or no compiler emits (gsBadEncoding)
	gsLeftNoSect         // a file without section headers, outside its FDEs
	gsLeftDead           // register form after an unconditional jump nothing reaches
	gsLeftKinds
)

var gsLeftName = [gsLeftKinds]string{"data-like bytes around it", "lazy file text not reached by the walk", "lazy anonymous text",
	"invalid encoding", "no section headers and no FDE", "after an unconditional jump no branch reaches, register form"}

// gsKnownCode is patchCode's known-code pass (ADR 0086 amendment): a %gs
// look-alike is rewritten or trapped only in known code. Bytes outside the
// executable sections are data ranges already (elfdata), and dataAround has judged
// the ones no FDE covers. Left here: invalid encodings (clause 2); in a file without
// section headers, the ones outside its FDEs (clause 1); and register forms after an
// unconditional jump that no direct branch, padding, FDE or function symbol start
// reaches (clause 4: data often sits right after a jump; ART reaches its Thread
// through absolute forms only). A left site joins cl.fixed. It reports whether it
// cloned cl.fixed (ownFixed).
func (as *addressSpace) gsKnownCode(code []byte, base uint64, skip, stop int, scan *scanResult, cl *claims, ownFixed *bool, st *siteStats, u unsureCtx) bool {
	var t0 int64
	if profkeys.On {
		t0 = qpc()
	}
	for i := range scan.sites {
		site := &scan.sites[i]
		if !site.fs || site.off < skip || site.off >= stop || cl.inFixed(site.off) {
			continue
		}
		x := site.win[site.s]
		b := code[x.off : x.off+x.n]
		if !hasGSPrefix(b) {
			continue
		}
		inUnsure := u.contains(site.off)
		reached := site.dead < 0 || entryIn(u.entries, site.dead, site.off)
		abs := gsAbsForm(b)
		kind := -1
		switch {
		case gsBadEncoding(b, x.op):
			kind = gsLeftInvalid
		case u.nosect && inUnsure:
			kind = gsLeftNoSect
		case !reached && !abs:
			kind = gsLeftDead
		}
		if profkeys.On {
			as.gsClassNote(u, site.off, b, inUnsure, reached, abs, kind)
		}
		if kind < 0 {
			continue
		}
		if !*ownFixed {
			cl.fixed, *ownFixed = slices.Clone(cl.fixed), true // (keep is the caller's)
		}
		cl.fixed = append(cl.fixed, rng{uint64(site.off), uint64(site.off + x.n)})
		debugf("site %#x left: %s", base+uint64(site.off), gsLeftName[kind])
		as.gsLeftNote(kind, base+uint64(site.off), gsLeftName[kind])
		st.fsLeft++
	}
	if profkeys.On {
		profkeys.Add("winstub %gs known-code pass, per mapped text", 1, qpc()-t0)
		profkeys.Add("winstub %gs known-code pass: entries kept (8 bytes each)", int64(len(u.entries)), 0)
	}
	return *ownFixed
}

// entryIn reports whether one of the sorted offsets es lies in [lo,hi].
func entryIn(es []int, lo, hi int) bool {
	i, _ := slices.BinarySearch(es, lo)
	return i < len(es) && es[i] <= hi
}

// gsClassNote counts a %gs site by file kind, FDE cover, reach and form for the
// probe (GVISOR_PROFSTATS), and names each register form after an unreached jump
// in libart or an oat file: the ones clause 4 leaves that could be real code.
// off is the site's offset in the buffer.
func (as *addressSpace) gsClassNote(u unsureCtx, off int, b []byte, inUnsure, reached, abs bool, kind int) {
	k := u.kind
	if k == "" {
		k = "other"
	}
	fde := "yes"
	switch {
	case !u.fdes:
		fde = "none"
	case inUnsure:
		fde = "no"
	}
	jmp, form, verdict := "reached", "reg", "patched"
	if !reached {
		jmp = "unreached"
	}
	if abs {
		form = "abs"
	}
	if kind >= 0 {
		verdict = "left: " + gsLeftName[kind]
	}
	profkeys.Count(fmt.Sprintf("winstub %%gs class: %s fde=%s jmp=%s %s -> %s", k, fde, jmp, form, verdict), 0)
	if !reached && !abs && (k == "libart" || k == "oat") {
		s := fmt.Sprintf("winstub %%gs unreached reg site: %s file+%#x: % x", k, u.fileOff+int64(off), b)
		profkeys.Count(s, 0)
		log.Printf("%s", s)
	}
}

// gsLeftNote counts a %gs instruction the patcher leaves as it is, by kind, and logs
// the first gsLeftLog addresses of each kind per address space with the view they
// are in: if one runs it reads the stub thread's TEB, not the guest's %gs base
// (ADR 0086). (The platform is not told the mapping's file name; the view's range
// and whether it is file text or anonymous say where.) The caller holds as.mu.
func (as *addressSpace) gsLeftNote(kind int, addr uint64, why string) {
	as.gsLeft[kind].Add(1)
	if profkeys.On {
		profkeys.Count("winstub %gs site: left as it is, "+why, 0)
	}
	if n := as.gsLeftLogged[kind].Add(1); n <= gsLeftLog {
		where := "no view"
		if v := as.findView(addr); v != nil {
			where = fmt.Sprintf("view %#x-%#x, file text: %v", v.lo, v.hi, v.walk != nil || as.textData[v.lo].anon == false)
		}
		log.Printf("winstub: %%gs instruction at %#x left unrewritten (%s; %s; stub pid %d, %d of %d logged)", addr, gsLeftName[kind], where, as.wpid, n, gsLeftLog)
	}
}

const gsLeftLog = 20
