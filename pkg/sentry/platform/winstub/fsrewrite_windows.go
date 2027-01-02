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
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log"
	"math/bits"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
	"gvisor.dev/gvisor/pkg/sentry/profkeys"
)

// Rewrite mode (ADR 0020): on CPUs without FSGSBASE every %fs instruction of the
// guest becomes a jump to a veneer (see fsVeneer) that adds the guest's %fs base,
// kept in the thread's TEB, to the address by hand. This file holds the Windows
// side: placing veneers, and moving a stopped thread out of one.

// fsForceUD2 (WINSTUB_FSUD2=1, a diagnostic) leaves every %fs instruction to the debugger path.
var fsForceUD2 = envOn("WINSTUB_FSUD2", false)

// fsVenInfo describes a veneer in the address space.
type fsVenInfo struct {
	lo, hi uint64 // code range (the entry is lo)
	w0     uint64 // guest address of the window it replaces
	v      *fsVeneer
	jlen   uint64 // length of the jump at w0 (0: the thread's own veneer, fsRunInline)
}

type fsKey struct {
	addr uint64
	h    [32]byte
}

// patchFS rewrites the %fs instruction of site into a jump to a veneer, or, if
// that is impossible, leaves it as ud2 for the debugger to run (fsRunInline).
func (as *addressSpace) patchFS(code []byte, base uint64, site *scanSite, cl *claims, st *siteStats, unsure bool, pads []padRun) {
	win, tgt := site.win[:site.n], site.tgt[:site.n]
	x := win[site.s]
	// A %gs site is never left as it is: the hardware %gs is the TEB, a mapped
	// address, so a missed one corrupts silently (ADR 0086). It gets a window, the
	// in-place call form, or ud2 for the debugger.
	gs := hasGSPrefix(code[x.off : x.off+x.n])
	why := "start of a range"
	badGS := false
	if x.cls != clsFS {
		if !gs {
			st.fsBad++
			debugf("unsupported %%fs instruction at %#x", base+uint64(x.off))
			if profkeys.On {
				profkeys.Count("winstub %fs site: left as it is, encoding not rewritable, "+fsForm(code[x.off:x.off+x.n]), 0)
				profkeys.Count(fmt.Sprintf("winstub %%fs site: left as it is, encoding not rewritable: % x", code[x.off:x.off+x.n]), 0)
			}
			return
		}
		why, badGS = "encoding not rewritable", true
	}
	if gs {
		as.gsSites.Add(1)
		if profkeys.On {
			profkeys.Count("winstub %gs site", 0)
			profkeys.Count("winstub gsloc "+as.probeWhere(base+uint64(x.off)), 0)
		}
	}
	// A jump rel32 reaches the veneer area from code below about 2 GiB; anything
	// else jumps through a pointer stored at the veneer (7 bytes).
	target := stubasm.FSVeneers
	if as.fbigView != nil {
		target = stubasm.FSBig
	}
	rel := int64(target) - int64(base) - int64(x.off)
	lens := []int{7}
	if rel > -(1<<31)+(1<<20) && rel < (1<<31)-(1<<20) {
		lens = []int{5, 7} // (7 if the veneer ends up out of rel32 reach after all)
	}
	switch {
	case fsForceUD2:
		why = "WINSTUB_FSUD2"
	case !unsure && !badGS:
		free := func(lo, hi int) bool { return !cl.taken(lo, hi) }
		if gs {
			if off, ok := gsInPlace(code[x.off : x.off+x.n]); ok && free(x.off, x.off+x.n) {
				if slot := as.gsTrampSlot(off); slot != 0 && slot < 1<<31 {
					copy(code[x.off:], gsInPlaceBytes(code[x.off:x.off+x.n], uint32(slot)))
					cl.add(x.off, x.off+x.n)
					st.fs++
					st.gsInPlace++
					if profkeys.On {
						profkeys.Count("winstub %gs site: in-place call or jmp through a trampoline", 0)
					}
					return
				}
				why = "no room for the trampoline"
			}
		}
		for _, minLen := range lens {
			a, b, ok := planFSWindow(win, tgt, site.s, minLen, free)
			var pins uint8
			if !ok && minLen == 7 {
				a, b, pins, ok = planFSPinned(win, tgt, site.s, as.fsPinAvail, free)
			}
			pad := false
			if !ok {
				a, b, ok = planFSPadding(win, tgt, site.s, minLen, free)
				pad = ok
			}
			if !ok {
				why = fmt.Sprintf("no window of %d bytes", minLen)
				if _, _, _, any := planFSPinned(win, tgt, site.s, nil, free); minLen == 7 && any {
					why = "pinned slots used up"
				}
				continue // (a 7-byte window through a pinned slot may exist where a 5-byte one does not)
			}
			if as.fsWindow(code, base, win, a, b, site.s, minLen, pins, cl) {
				st.fs++
				if pad {
					// The jump sits in the padding; the %fs instruction, a branch
					// target, becomes a short jump back to it (planFSPadding).
					code[x.off], code[x.off+1] = 0xEB, byte(int8(win[a].off-(x.off+2)))
				}
				if profkeys.On {
					k := fmt.Sprintf("winstub %%fs site: veneer, jump of %d bytes", minLen)
					if pins != 0 {
						k += ", pinned slot"
					}
					if pad {
						k += " in the padding before it"
					}
					profkeys.Count(k, 0)
				}
				return
			}
			why = "veneer area full or veneer not buildable"
		}
		// The last resort before the debugger: padding nearby (planFSNearPad).
		for _, minLen := range lens {
			if !free(x.off, x.off+x.n) {
				break
			}
			if at, end, near := planFSNearPad(pads, x, minLen, free); near && as.fsNearPad(code, base, win, site.s, at, end, minLen, cl) {
				st.fs++
				if profkeys.On {
					profkeys.Count(fmt.Sprintf("winstub %%fs site: veneer, jump of %d bytes in padding nearby", minLen), 0)
				}
				return
			}
		}
		for _, minLen := range lens {
			if !free(x.off, x.off+x.n) {
				break
			}
			hop, end1, at, end, relay := planFSRelay(pads, x, minLen, free)
			if !relay || !as.fsNearPad(code, base, win, site.s, at, end, minLen, cl) {
				continue
			}
			// The hop: a jmp over it at the run's start; the site jumps to it, not to the jump.
			code[hop-2], code[hop-1] = 0xEB, byte(end1-hop)
			code[hop], code[hop+1] = 0xEB, byte(int8(at-(hop+2)))
			for i := hop + 2; i < end1; i++ {
				code[i] = 0xCC
			}
			cl.add(hop-2, end1)
			code[x.off+1] = byte(int8(hop - (x.off + 2)))
			st.fs++
			if profkeys.On {
				profkeys.Count(fmt.Sprintf("winstub %%fs site: veneer, jump of %d bytes in padding nearby, through a hop", minLen), 0)
			}
			return
		}
	}
	if profkeys.On {
		profkeys.Count("winstub %fs site: debugger, "+why, 0)
		if gs {
			profkeys.Count("winstub %gs site: debugger, "+why, 0)
			profkeys.Count("winstub gsform "+why+" | "+insnForm(code[x.off:x.off+x.n]), 0)
			as.probeGSUD2(code, base, x.off, x.n, why, unsure)
		}
	}
	if gs {
		st.gsUD2++
	}
	if cl.taken(x.off, x.off+x.n) {
		st.fsBad++
		if profkeys.On {
			profkeys.Count("winstub %fs site: left as it is, its bytes taken by another window, "+fsForm(code[x.off:x.off+x.n]), 0)
		}
		return
	}
	as.fsUD2[base+uint64(x.off)] = append([]byte(nil), code[x.off:x.off+x.n]...)
	as.fsWhy[base+uint64(x.off)] = why
	as.jot(mFSUD2, base+uint64(x.off))
	as.jot(mFSWhy, base+uint64(x.off))
	code[x.off], code[x.off+1] = 0x0F, 0x0B
	cl.add(x.off, x.off+x.n)
	st.fsUD2++
	debugf("%%fs ud2 site %#x", base+uint64(x.off))
}

// gsTrampKey is the key under which the trampoline of offset off is remembered in
// fsWhy (so that the text cache's deltas carry it): an address in the free gap
// of the stub area between its code and the syscall veneers, never a guest one.
func gsTrampKey(off int32) uint64 { return stubasm.StubCode + stubasm.StubCodeSize + uint64(off) }

// gsTrampSlot returns the address of the slot that holds the trampoline of offset
// off (gsTramp), made on first use: one per distinct offset in an address space,
// shared by every call or jmp site of it. 0 if the veneer area is full. The caller
// holds as.mu.
func (as *addressSpace) gsTrampSlot(off int32) uint64 {
	key := gsTrampKey(off)
	if v, ok := as.fsWhy[key]; ok {
		if slot, err := strconv.ParseUint(v, 16, 64); err == nil {
			return slot
		}
	}
	const vlen = (8 + gsTrampLen + 7) &^ 7
	va := as.fsAlloc(vlen)
	if va == 0 {
		return 0
	}
	entry := va + 8
	as.fsPut(va, binary.LittleEndian.AppendUint64(nil, entry))
	as.fsPut(entry, gsTramp(off))
	as.fsWhy[key] = strconv.FormatUint(va, 16)
	as.jot(mFSWhy, key)
	vi := &fsVenInfo{lo: entry, hi: entry + gsTrampLen, v: &fsVeneer{gsTramp: true, gsOff: off}}
	i := sort.Search(len(as.fsVen), func(i int) bool { return as.fsVen[i].lo > vi.lo })
	as.fsVen = append(as.fsVen, nil)
	copy(as.fsVen[i+1:], as.fsVen[i:])
	as.fsVen[i] = vi
	if as.jr != nil {
		as.jr.fsVen = append(as.jr.fsVen, vi)
	}
	as.gsTramps.Add(1)
	return va
}

// gsTrampFix moves a thread stopped inside a trampoline out of it: the rest of
// the trampoline is done for it, so it is reported at the target of the call or
// jmp (a call's return address is on the stack already) with rbx the guest's. If
// the guest's base cannot be read there (the call would have faulted), it is
// reported at the trampoline's start, which a fault there tells the guest.
func (as *addressSpace) gsTrampFix(t *thread, info *fsVenInfo, rip uint64) uint64 {
	off := uint32(rip - info.lo)
	if off >= gsTrampLoad && off < gsTrampLen {
		if v, ok := as.readTebSlot(t, stubasm.TebSave); ok && off < gsTrampJmp {
			*t.reg(3) = v
		}
	}
	if off >= gsTrampJmp {
		if v, ok := as.readTebSlot(t, stubasm.TebSave); ok {
			return v
		}
		return rip
	}
	b, ok := as.readStub(t.gsGiven+uint64(int64(info.v.gsOff)), 8)
	if !ok {
		return info.lo
	}
	return binary.LittleEndian.Uint64(b)
}

// fsWindow builds the veneer of the window win[a..b] and replaces the window by
// a jump of minLen bytes to it; pins (7 bytes only) are the offsets of the jump
// whose byte must be int3 (planFSPinned).
func (as *addressSpace) fsWindow(code []byte, base uint64, win []ins, a, b, s, minLen int, pins uint8, cl *claims) bool {
	return as.fsWindowAt(code, base, win, a, b, s, minLen, pins, cl, -1, 0)
}

// fsNearPad is fsWindow for the %fs instruction win[s] alone with its jump at
// code[at] in a run of padding that starts at at-2 and is padLen long
// (planFSNearPad) that ends at end: the run starts with a jmp to its end, and the
// instruction becomes a 2-byte jmp to at.
func (as *addressSpace) fsNearPad(code []byte, base uint64, win []ins, s, at, end, minLen int, cl *claims) bool {
	return as.fsWindowAt(code, base, win, s, s, s, minLen, 0, cl, at, end)
}

// fsWindowAt is fsWindow with the jump at code[jumpAt] instead of the window start
// when jumpAt >= 0 (fsNearPad).
func (as *addressSpace) fsWindowAt(code []byte, base uint64, win []ins, a, b, s, minLen int, pins uint8, cl *claims, jumpAt, padEnd int) bool {
	v, ok := buildFSVeneer(code, base, win, a, b, s)
	if !ok {
		return false
	}
	w0off := win[a].off
	w0 := base + uint64(w0off)
	wlen := int(v.winLen)
	key := fsKey{addr: w0, h: sha256.Sum256(code[w0off : w0off+wlen])}
	fsc := as.fsCacheMap()
	slot, cached := fsc[key]
	if cached && !pinFits(slot, pins) {
		cached = false // (a slot of the same window made without pins: patched again with them)
	}
	var entry uint64
	if cached {
		entry = binary.LittleEndian.Uint64(as.fsGet(slot, 8))
	} else {
		// The slot holding the entry address comes first, the code after it;
		// a pinned slot lives apart from the code.
		vlen := uint64(8+len(v.code)+7) &^ 7
		if pins != 0 {
			if slot = as.fsPinSlot(pins); slot == 0 {
				return false
			}
			vlen -= 8
		}
		va := as.fsAlloc(vlen)
		if va == 0 {
			if pins != 0 {
				as.fsPinRelease(pins) // (the slot just taken is the last of its kind)
			}
			return false
		}
		if pins == 0 {
			slot, entry = va, va+8
		} else {
			entry = va
		}
		if minLen == 5 {
			from := w0
			if jumpAt >= 0 {
				from = base + uint64(jumpAt)
			}
			if d := int64(entry) - int64(from+5); d != int64(int32(d)) {
				return false // (the veneer ended up out of reach of this code: only the low area can do that)
			}
		}
		as.fsPut(slot, binary.LittleEndian.AppendUint64(nil, entry))
		as.fsPut(entry, v.code)
		for _, o := range v.abs {
			as.absAt = append(as.absAt, absRec{entry + uint64(o), regionOf(w0)})
		}
		fsc[key] = slot
		if as.jr != nil {
			as.jr.fsKeys = append(as.jr.fsKeys, key)
		}
		vi := &fsVenInfo{lo: entry, hi: entry + uint64(len(v.code)), w0: w0, v: v, jlen: 7}
		if minLen == 5 {
			vi.jlen = 5
		}
		if jumpAt >= 0 {
			vi.jlen = 2 // (the window holds only the jmp to the padding)
		}
		i := sort.Search(len(as.fsVen), func(i int) bool { return as.fsVen[i].lo > vi.lo })
		as.fsVen = append(as.fsVen, nil)
		copy(as.fsVen[i+1:], as.fsVen[i:])
		as.fsVen[i] = vi
		if as.jr != nil {
			as.jr.fsVen = append(as.jr.fsVen, vi)
		}
		v.code = nil
	}
	jOff := w0off
	if jumpAt >= 0 {
		jOff = jumpAt
	}
	ja := base + uint64(jOff)
	var j []byte
	if minLen == 5 {
		j = []byte{0xE9}
		j = binary.LittleEndian.AppendUint32(j, uint32(int32(int64(entry)-int64(ja+5))))
		as.relAt = append(as.relAt, relRec{ja + 1, entry})
	} else {
		j = []byte{0xFF, 0x24, 0x25}
		j = binary.LittleEndian.AppendUint32(j, uint32(slot))
	}
	if jumpAt >= 0 {
		// The padding: a jmp over it, the jump, int3 to its end (nothing runs
		// there); the window: a jmp to the jump, int3.
		code[jumpAt-2], code[jumpAt-1] = 0xEB, byte(padEnd-jumpAt)
		copy(code[jumpAt:], j)
		for i := jumpAt + len(j); i < padEnd; i++ {
			code[i] = 0xCC
		}
		cl.add(jumpAt-2, padEnd)
		w := []byte{0xEB, byte(int8(jumpAt - (w0off + 2)))}
		for len(w) < wlen {
			w = append(w, 0xCC)
		}
		copy(code[w0off:], w)
		cl.add(w0off, w0off+wlen)
		return true
	}
	for len(j) < wlen {
		j = append(j, 0xCC) // (planFSWindow: the other instruction starts are here)
	}
	copy(code[w0off:], j)
	cl.add(w0off, w0off+wlen)
	// A thread the Sentry hands back at one of the displaced instructions (after
	// a signal, say) re-enters the veneer there. The veneer of a cached window
	// was built from the same bytes, so its bounds are the ones just built.
	for _, bd := range v.bnd {
		if bd.o != 0 && bd.o < v.winLen {
			as.restartAt[w0+uint64(bd.o)] = entry + uint64(bd.v)
			as.jot(mRestart, w0+uint64(bd.o))
		}
	}
	return true
}

// windowResume handles the int3 a thread hits when it enters a patched %fs
// window at one of its inner instruction starts, which the platform reports
// as the thread's address when it stops inside the veneer (fsFix) and which a
// signal handler may return to with a plain ret: the thread continues in the
// veneer at that instruction.
func (as *addressSpace) windowResume(t *thread, ctx *ctxBuf, a uint64) bool {
	as.mu.Lock()
	target, ok := as.restartAt[a]
	as.mu.Unlock()
	if !ok || a < stubasm.GuestMin {
		return false
	}
	if b, ok := as.readStub(a, 1); !ok || b[0] != 0xCC {
		return false
	}
	*ctx.u64(ctxRipOff) = target
	return ctx.set(t.hThread, "fs window")
}

// fsUD2At returns the original bytes of a %fs instruction left as ud2 at a.
func (as *addressSpace) fsUD2At(a uint64) []byte {
	var t0 int64
	if profkeys.On {
		t0 = qpc()
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	if b := as.fsUD2[a]; b != nil {
		as.fsHits[a]++
		if profkeys.On {
			profkeys.Count("winstub %fs debugger run: "+as.fsWhy[a], 0)
			profkeys.Count("winstub %fs debugger run: wait for the address space lock", qpc()-t0)
			if hasGSPrefix(b) {
				w, ok := as.probeSite[a]
				if !ok {
					w = "? (text from the cache) | " + as.fsWhy[a]
				}
				profkeys.Count("winstub gsrun "+w, 0)
			}
			profkeys.Count(fmt.Sprintf("winstub %%fs debugger run at page offset %#x, % x", a&0xfff, b), 0)
			// (probe only: the hot list by guest address, sandbox-wide; resolved against the guest's maps)
			seg := "fs"
			if hasGSPrefix(b) {
				seg = "gs"
			}
			profkeys.Count(fmt.Sprintf("winstub hotrip %s %#x %s | % x", seg, a, as.fsWhy[a], b), 0)
			if as.fsHits[a] == 50 {
				// (the page offset and the bytes around find the site in the file)
				ctx, _ := as.readStub(a-16, 48)
				log.Printf("winstub: hot %%fs debugger site %#x (page offset %#x), %s: % x", a, a&0xfff, as.fsWhy[a], ctx)
			}
		}
		return b
	}
	return nil
}

// fsLocate finds the veneer a stopped thread's rip is in: one the debugger set
// up for the thread (t.dyn), or one in the shared area.
func (as *addressSpace) fsLocate(t *thread, rip uint64) *fsVenInfo {
	if d := t.dyn; d != nil && rip >= d.lo && rip < d.hi {
		return d
	}
	inBig := rip >= stubasm.FSBig && rip < stubasm.FSBig+stubasm.FSBigSize
	if !inBig && (rip < stubasm.Veneers || rip >= stubasm.FSVeneers+stubasm.FSVeneersSize) {
		return nil
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	i := sort.Search(len(as.fsVen), func(i int) bool { return as.fsVen[i].hi > rip })
	if i < len(as.fsVen) && as.fsVen[i].lo <= rip {
		return as.fsVen[i]
	}
	return nil
}

// unwind translates the instruction pointer of a thread stopped inside the veneer
// to the guest address the Sentry must see. restore is set when the guest's
// scratch register r1 is in the TEB save slot and must be put back; rspAdj is
// added to the guest's rsp (a call's push undone).
func (info *fsVenInfo) unwind(rip uint64) (newRip uint64, r1 int, restore bool, rspAdj uint64) {
	v := info.v
	off := uint32(rip - info.lo)
	if v.takenV != 0 && off >= v.takenV {
		return uint64(int64(info.w0) + v.takenO), 0, false, 0 // the stub of a taken jcc: at its target
	}
	o := uint32(0)
	switch {
	case v.branch != 0 && off >= v.saved:
		// A call or jmp has not happened until its final jmp has run: the
		// instruction runs again from the start.
		o = v.fsO
		if off <= v.restore {
			r1, restore = int(v.r1), true // (up to and including the xchg)
		}
		if v.branch == 2 && off >= v.jmpAt {
			rspAdj = 8
		}
	case off >= v.restore && off < v.restore+v.rlen:
		o, r1, restore = v.afterO, int(v.r1), true // the instruction has completed: continue after it (in the restore, r2 first)
	case off >= v.saved && off < v.restore:
		o, r1, restore = v.fsO, int(v.r1), true
	default:
		for _, bd := range v.bnd {
			if bd.v > off {
				break
			}
			o = bd.o
		}
	}
	// An instruction under the jump's bytes: back to the window start if the
	// instructions before it can run again (rollsBack).
	if o > 0 && uint64(o) < info.jlen {
		for _, bd := range v.bnd {
			if bd.o == o && bd.roll {
				o = 0
				break
			}
		}
	}
	return info.w0 + uint64(o), r1, restore, rspAdj
}

// inJump reports whether a thread stopped at rip inside the veneer would be
// reported at an address inside the bytes of the jump that replaced the window
// (a displaced instruction there that cannot fault and does not roll back, or
// the end of the %fs instruction): a thread returning there with a plain ret
// would run the jump's bytes. Every other inner instruction start lies in the
// int3 filler (windowResume).
func (info *fsVenInfo) inJump(rip uint64) bool {
	if info.v.gsTramp {
		return false
	}
	r, _, _, _ := info.unwind(rip)
	return r > info.w0 && r < info.w0+info.jlen
}

// fsFix is called with the stop address of a thread about to be parked. If the
// thread is inside a veneer, it returns the guest address to report and puts the
// guest's scratch register back in the thread's page.
func (as *addressSpace) fsFix(t *thread, rip uint64) (newRip uint64, ok bool) {
	if !as.p.fsVeneers {
		return rip, false
	}
	info := as.fsLocate(t, rip)
	if info == nil {
		return rip, false
	}
	if info.v.gsTramp {
		return as.gsTrampFix(t, info, rip), true
	}
	n := as.nFSFix.Add(1)
	newRip, r1, restore, rspAdj := info.unwind(rip)
	// The Sentry hands newRip back, inside the window the jump replaced: it must lead
	// into the veneer again (patchText registered it, unless the entry was purged since).
	if newRip > info.w0 && newRip < info.w0+uint64(info.v.winLen) {
		as.mu.Lock()
		_, had := as.restartAt[newRip]
		for _, bd := range info.v.bnd {
			if bd.o == uint32(newRip-info.w0) {
				as.restartAt[newRip] = info.lo + uint64(bd.v)
				break
			}
		}
		as.mu.Unlock()
		if !had {
			debugf("FSFIX: no restart entry for %#x (registered now)", newRip)
		}
	}
	if n <= 200 {
		debugf("FSFIX stub pid %d thread %d: stopped at %#x in the veneer of %#x, back to %#x (restore r%d: %v)", as.wpid, t.idx, rip, info.w0, newRip, r1, restore)
	}
	*t.reg(4) += rspAdj
	if restore {
		if v, ok := as.readTebSlot(t, stubasm.TebSave); ok {
			if n <= 200 {
				debugf("FSFIX r%d was %#x in the context, the save slot holds %#x (teb %#x, flags %#x)", r1, *t.reg(r1), v, t.teb, *t.u64(stubasm.PgFlags))
			}
			*t.reg(r1) = v
			if info.v.two {
				if v2, ok := as.readTebSlot(t, stubasm.TebSave2); ok {
					*t.reg(int(info.v.r2)) = v2
				}
			}
		} else {
			debugf("cannot read the TEB save slot of thread %d", t.idx)
		}
	}
	return newRip, true
}

// readTebSlot reads a qword of the stub thread's TEB.
func (as *addressSpace) readTebSlot(t *thread, off uint32) (uint64, bool) {
	if !as.tebOf(t) {
		return 0, false
	}
	b, ok := as.readStub(t.teb+uint64(off), 8)
	if !ok {
		return 0, false
	}
	return binary.LittleEndian.Uint64(b), true
}

// tebOf finds the address of the stub thread's TEB (t.teb).
func (as *addressSpace) tebOf(t *thread) bool {
	if t.teb == 0 {
		var tbi [6]uintptr // ExitStatus, TebBaseAddress, ClientId (2), AffinityMask, Priority|BasePriority
		var n uint32
		if r, _, _ := pNtQueryInformationThread.Call(t.hThread, 0, uintptr(unsafe.Pointer(&tbi[0])), unsafe.Sizeof(tbi), uintptr(unsafe.Pointer(&n))); r != 0 {
			return false
		}
		t.teb = uint64(tbi[1])
	}
	return true
}

// checkTLSSlots verifies that TlsSlots[1..6] of the stub (TebSave, TebFS, the callback's two, TebGS, TebSave2)
// are not allocated by anything in the stub process: the PEB's TLS bitmap must not
// have their bits set. Something that owned one would have its value overwritten by
// the veneers, and the veneers would read its value as a base. The stub is a process
// without a CRT, so nothing is expected to; a stub that fails the check does not
// start (ADR 0086). A bitmap that cannot be read is logged and let pass.
func (as *addressSpace) checkTLSSlots(t *thread) error {
	if !as.tebOf(t) {
		log.Printf("winstub: TLS slots not checked: no TEB address (stub pid %d)", as.wpid)
		return nil
	}
	rd := func(a uint64, n int) []byte {
		b, ok := as.readStub(a, n)
		if !ok {
			return nil
		}
		return b
	}
	peb := rd(t.teb+0x60, 8) // TEB.ProcessEnvironmentBlock
	if peb == nil {
		log.Printf("winstub: TLS slots not checked: TEB %#x not readable (stub pid %d)", t.teb, as.wpid)
		return nil
	}
	bm := rd(binary.LittleEndian.Uint64(peb)+0x78, 8) // PEB.TlsBitmap -> RTL_BITMAP
	if bm == nil || binary.LittleEndian.Uint64(bm) == 0 {
		log.Printf("winstub: TLS slots not checked: TLS bitmap not readable (stub pid %d)", as.wpid)
		return nil
	}
	hdr := rd(binary.LittleEndian.Uint64(bm), 16) // {SizeOfBitMap uint32, Buffer *uint32 at +8}
	if hdr == nil || rd(binary.LittleEndian.Uint64(hdr[8:]), 4) == nil {
		log.Printf("winstub: TLS slots not checked: TLS bitmap buffer not readable (stub pid %d)", as.wpid)
		return nil
	}
	buf := rd(binary.LittleEndian.Uint64(hdr[8:]), 4)
	bits := binary.LittleEndian.Uint32(buf)
	if bits&0x7E == 0 {
		log.Printf("winstub: TLS slots 1..6 free (bitmap %#x, stub pid %d)", bits, as.wpid)
		return nil
	}
	return fmt.Errorf("winstub: the stub process uses TLS slots the veneers need (TebSave/TebFS/TebGS/TebSave2 are TlsSlots[1..6]; allocated bits %#x): the guest's %%fs/%%gs bases would be corrupted", bits&0x7E)
}

// syncGS gives the stub thread the guest's %gs base (t.gsWant) in its TEB (TebGS)
// if it holds another one; the veneers and trampolines of %gs sites read it there
// (ADR 0086). The stub's return path never writes it, so a thread that never has a
// %gs base costs nothing. The thread is waiting for its reply, or not started.
func (as *addressSpace) syncGS(t *thread) bool {
	if t.gsWant == t.gsGiven {
		return true
	}
	if !as.tebOf(t) {
		return false
	}
	v := t.gsWant
	var n uintptr
	t0 := qpc()
	_, err := call(pWriteProcMem, as.h, uintptr(t.teb+uint64(stubasm.TebGS)), uintptr(unsafe.Pointer(&v)), 8, uintptr(unsafe.Pointer(&n)))
	dt := qpc() - t0
	as.gsWrites.Add(1)
	as.gsWriteNS.Add(uint64(dt))
	if profkeys.On {
		profkeys.Count("winstub %gs base written to the stub thread's TEB", dt)
	}
	if err != nil {
		return false
	}
	t.gsGiven = v
	return true
}

// fsRunInline runs the %fs instruction orig at rip, which was left as ud2, in a
// veneer of the thread's own page, and continues the thread there. It reports
// false if the instruction cannot be run that way.
func (as *addressSpace) fsRunInline(t *thread, ctx *ctxBuf, rip uint64, orig []byte) bool {
	as.nFSInline.Add(1)
	list := []ins{{off: 0, n: len(orig), cls: clsFS}}
	v, ok := buildFSVeneer(orig, rip, list, 0, 0, 0)
	if !ok || len(v.code) > stubasm.PgDynSize {
		// The caller gives the guest a SIGILL (or leaves the fault to the Sentry): say so,
		// a few times per address space.
		if n := as.nFSInlineFail.Add(1); n <= 5 {
			log.Printf("winstub: %%fs/%%gs instruction at %#x cannot run in a veneer (% x): the guest gets a fatal signal (stub pid %d)", rip, orig, as.wpid)
		}
		return false
	}
	copy(unsafe.Slice((*byte)(unsafe.Add(t.page, stubasm.PgDyn)), len(v.code)), v.code)
	lo := t.addr + stubasm.PgDyn
	t.dyn = &fsVenInfo{lo: lo, hi: lo + uint64(len(v.code)), w0: rip, v: v}
	v.code = nil
	*ctx.u64(ctxRipOff) = lo
	return ctx.set(t.hThread, "fs inline")
}

// fsFault runs an %fs instruction that faulted in unpatched writable and executable
// memory (ADR 0030, 0031): the base is zero in this mode, so the access went to
// the bare operand (below 64 KiB or in the kernel's half for the offsets of TLS).
// The instruction runs in the thread's own veneer, as for a ud2 site.
//
// The same goes for an %fs instruction in patched text that patchFS left alone
// because no FDE covers it (a possible table, textInfo.unsure): the patcher did
// not miss it. The same goes for one in the lazy text of a file that the flow of
// the code did not reach (walk.go), and for every one in lazy anonymous text (ADR
// 0053). Any other %fs fault in text is a miss (the caller logs it).
func (as *addressSpace) fsFault(t *thread, ctx *ctxBuf, rip uint64) bool {
	as.mu.Lock()
	v := as.findView(rip)
	rwx := v != nil && v.rwx()
	left, anon := false, false
	if v != nil && v.walk != nil && v.priv != nil {
		left = true // lazy file text: an %fs instruction no reached instruction covers
	} else if v != nil && !rwx && (as.textData[v.lo].anon || v.lazy && v.walk == nil) {
		// Lazy anonymous text, patched or (mapped lazily again since the fault) not:
		// no %fs site is patched, so the instruction is the guest's.
		left, anon = true, true
		if v.lazy {
			debugf("%%fs at %#x in a lazy view of anonymous text (mapped lazily again since the fault)", rip)
		}
	} else if v != nil && !rwx {
		for _, r := range as.textData[v.lo].unsure {
			if rip-v.lo >= r.lo && rip-v.lo < r.hi {
				left = true
				break
			}
		}
	}
	as.mu.Unlock()
	if !rwx && !left {
		return false
	}
	b, ok := as.readStub(rip, 15)
	if !ok || !hasFSOnlyPrefix(b) {
		return false
	}
	n := insnLen(b)
	if n == 0 {
		return false
	}
	if as.p.fsPoison {
		as.fsCensus(ctx, rip, b[:n])
	}
	if profkeys.On {
		as.fsExposure("rewrite debugger run", rip)
		if anon {
			profkeys.Count("winstub %fs debugger run: lazy anonymous text", 0)
		} else if left {
			profkeys.Count("winstub %fs debugger run: left, outside the file's FDEs", 0)
		} else {
			profkeys.Count("winstub %fs debugger run: writable and executable memory", 0)
		}
	}
	return as.fsRunInline(t, ctx, rip, b[:n])
}

// fsSplitRun handles the int3 that stands for an %fs instruction split between
// two pieces of text (see patchText): the whole instruction is read from the
// guest now and run in the thread's own veneer, as for a ud2 site.
func (as *addressSpace) fsSplitRun(t *thread, ctx *ctxBuf, a uint64) bool {
	as.mu.Lock()
	head := as.fsSplit[a]
	as.mu.Unlock()
	if head == nil {
		return false
	}
	if profkeys.On {
		profkeys.Count("winstub %fs debugger run: split between pieces", 0)
	}
	*ctx.u64(ctxRipOff) = a // the int3 itself (the exception reports the next byte)
	next := a + uint64(len(head))
	rest, ok := as.readStub(next, 16)
	if !ok {
		// The piece that holds the rest is not mapped: an instruction fetch fault
		// there, the Sentry maps it and the thread comes back to the int3.
		as.park(t, ctx, request{kind: reqFault, sig: 11, code: 1, addr: next, at: hostarch.AccessType{Execute: true}})
		return true
	}
	joined := append(append([]byte(nil), head...), rest...)
	n := insnLen(joined)
	if n < len(head) {
		n = 0
	}
	if n == 0 || !as.fsRunInline(t, ctx, a, joined[:n]) {
		as.park(t, ctx, request{kind: reqFault, sig: 4, code: 1, addr: a})
	}
	return true
}

// fsAlloc returns the address of n bytes for a veneer, 0 if there is no room: in
// the big area (committing it as it fills), else in the low area and the end of
// the syscall veneers' space.
func (as *addressSpace) fsAlloc(n uint64) uint64 {
	if as.fbigView != nil && as.gcur+n <= stubasm.FSPin {
		ok := true
		for as.gcommit < as.gcur+n {
			if _, err := windows.VirtualAlloc(uintptr(as.fbigView)+uintptr(as.gcommit-stubasm.FSBig), uintptr(stubasm.FSBigChunk), windows.MEM_COMMIT, windows.PAGE_READWRITE); err != nil {
				debugf("commit of the %%fs veneer area: %v", err)
				ok = false
				break
			}
			as.gcommit += stubasm.FSBigChunk
		}
		if ok {
			va := as.gcur
			as.gcur += n
			notePeak(&fsPeakBig, as.gcur-stubasm.FSBig, "big", stubasm.FSPin-stubasm.FSBig)
			return va
		}
	}
	switch {
	case as.fcur+n <= stubasm.FSVeneers+stubasm.FSVeneersSize:
		va := as.fcur
		as.fcur += n
		notePeak(&fsPeakLow, as.fcur-stubasm.FSVeneers, "low", stubasm.FSVeneersSize)
		return va
	case as.ftop-n >= as.vcur:
		// The area is full: take room from the end of the private syscall
		// veneers, which use little of theirs.
		as.ftop -= n
		return as.ftop
	}
	return 0
}

// The most %fs veneer bytes any address space of this Sentry has used in the
// big and in the low area. The low area is used only when the big one is full
// (or absent); ADR 0035 shrinks it.
var fsPeakBig, fsPeakLow atomic.Uint64

// FSVeneerPeaks returns the high-water marks of the big and the low %fs veneer
// areas, in bytes.
func FSVeneerPeaks() (big, low uint64) { return fsPeakBig.Load(), fsPeakLow.Load() }

// notePeak raises *p to v, logging when the mark doubles (from 1 MiB for the big
// area, from the first byte for the low one).
func notePeak(p *atomic.Uint64, v uint64, area string, size uint64) {
	for {
		old := p.Load()
		if v <= old {
			return
		}
		if p.CompareAndSwap(old, v) {
			if bits.Len64(v) > bits.Len64(old) && (area == "low" || v >= 1<<20) {
				log.Printf("winstub: %%fs veneers: %s area high-water mark %d of %d bytes", area, v, size)
			}
			return
		}
	}
}

// fsPut writes veneer code at an address fsAlloc returned.
func (as *addressSpace) fsPut(va uint64, b []byte) {
	if va >= stubasm.FSBig && va < stubasm.FSBig+stubasm.FSBigSize {
		copy(unsafe.Slice((*byte)(unsafe.Add(as.fbigView, va-stubasm.FSBig)), len(b)), b)
		as.jotArea(va, len(b))
		return
	}
	as.areaWrite(va, b)
}

// fsGet reads n bytes of veneer memory at an address fsAlloc or fsPinSlot returned.
func (as *addressSpace) fsGet(va uint64, n int) []byte {
	if va >= stubasm.FSBig && va < stubasm.FSBig+stubasm.FSBigSize {
		return append([]byte(nil), unsafe.Slice((*byte)(unsafe.Add(as.fbigView, va-stubasm.FSBig)), n)...)
	}
	if !as.areaCommit(va, uint64(n)) { // (written before; a read of a reserved page would fault)
		return make([]byte, n)
	}
	return append([]byte(nil), unsafe.Slice((*byte)(as.areaPtr(va)), n)...)
}

// fsPins counts the pinned slots in use (ADR 0026), by kind. A pinned slot's
// address has 0xcc in the bytes that land at the pinned offsets of the jump
// `ff 24 25 <slot>`: byte 1 at offset 4, byte 2 at offset 5. They are at the top
// of the big area ([FSPin, FSBig+FSBigSize), FSPin = 0x7fcc0000, so byte 2 is
// 0xcc in its first 64 KiB):
//   - both offsets: the row FSPin+0xcc00 (32 slots of 8 bytes);
//   - offset 5: the rest of FSPin's first 64 KiB;
//   - offset 4: the rows 0xcc00 of the 64 KiB blocks above it (49 blocks, 0x7fcd..0x7ffd).
//
// 9,760 slots in all (ADR 0026 had 9,824 at 0x41cc0000).
type fsPins struct{ n4, n5, n45 int }

const (
	pinRowLen  = 0x100
	pinRowSize = pinRowLen / 8
	pinBlock   = 0x10000
)

// pinAddr returns the address of the i-th slot of kind pins, false past the last.
func pinAddr(pins uint8, i int) (uint64, bool) {
	row := stubasm.FSPin + 0xCC00
	switch pins {
	case pinAt4 | pinAt5:
		return row + 8*uint64(i), i < pinRowSize
	case pinAt5:
		a := stubasm.FSPin + 8*uint64(i)
		if a >= row {
			a += pinRowLen
		}
		return a, a < stubasm.FSPin+pinBlock
	case pinAt4:
		a := row + uint64(1+i/pinRowSize)*pinBlock + 8*uint64(i%pinRowSize)
		return a, a < stubasm.FSBig+stubasm.FSBigSize
	}
	return 0, false
}

// pinFits reports whether the jump through slot has int3 at the offsets pins.
func pinFits(slot uint64, pins uint8) bool {
	return (pins&pinAt4 == 0 || byte(slot>>8) == 0xCC) && (pins&pinAt5 == 0 || byte(slot>>16) == 0xCC)
}

// used returns the ranges the pinned slots in use cover.
func (p fsPins) used() []rng {
	var r []rng
	add := func(pins uint8, n int) {
		for i := 0; i < n; i++ {
			a, _ := pinAddr(pins, i)
			if k := len(r) - 1; k >= 0 && r[k].hi == a {
				r[k].hi += 8
			} else {
				r = append(r, rng{a, a + 8})
			}
		}
	}
	add(pinAt5, p.n5)
	add(pinAt4|pinAt5, p.n45)
	add(pinAt4, p.n4)
	return r
}

// count returns the counter of the slots of kind pins.
func (p *fsPins) count(pins uint8) *int {
	switch pins {
	case pinAt5:
		return &p.n5
	case pinAt4 | pinAt5:
		return &p.n45
	}
	return &p.n4
}

// fsPinAvail reports whether a pinned slot of kind pins is left.
func (as *addressSpace) fsPinAvail(pins uint8) bool {
	_, ok := pinAddr(pins, *as.pins.count(pins))
	return as.fbigView != nil && ok
}

// fsPinRelease gives back the last slot of kind pins that fsPinSlot returned.
func (as *addressSpace) fsPinRelease(pins uint8) {
	if n := as.pins.count(pins); *n > 0 {
		*n--
	}
}

// fsPinSlot returns a free pinned slot of kind pins, committed, or 0.
func (as *addressSpace) fsPinSlot(pins uint8) uint64 {
	if as.fbigView == nil {
		return 0
	}
	n := as.pins.count(pins)
	a, ok := pinAddr(pins, *n)
	if !ok || !pinFits(a, pins) || !as.fsPinCommit(a, a+8) {
		return 0
	}
	*n++
	return a
}

// fsPinCommit commits the pages of [lo,hi) that lie in the pinned slots (the
// rest of the big area is committed as it fills).
func (as *addressSpace) fsPinCommit(lo, hi uint64) bool {
	lo = max(lo, stubasm.FSPin)
	if as.fbigView == nil || hi <= lo {
		return true
	}
	lo, hi = lo&^0xFFF, (hi+0xFFF)&^0xFFF
	if _, err := windows.VirtualAlloc(uintptr(as.fbigView)+uintptr(lo-stubasm.FSBig), uintptr(hi-lo), windows.MEM_COMMIT, windows.PAGE_READWRITE); err != nil {
		debugf("commit of the pinned %%fs slots: %v", err)
		return false
	}
	return true
}

// insnForm is the instruction's prefixes, opcode and ModRM in hex, without
// displacement or immediate (probe only: groups %gs sites by encoding form).
func insnForm(b []byte) string {
	i := 0
	for i < len(b) && (b[i] == 0x65 || b[i] == 0x64 || b[i] == 0x66 || b[i] == 0x67 || b[i] == 0xf0 || b[i] == 0xf2 || b[i] == 0xf3 || b[i]&0xf0 == 0x40) {
		i++
	}
	if i < len(b) && b[i] == 0x0f {
		i++
		if i < len(b) && (b[i] == 0x38 || b[i] == 0x3a) {
			i++
		}
	}
	i += 2 // opcode, ModRM
	if i > len(b) {
		i = len(b)
	}
	return fmt.Sprintf("% x", b[:i])
}

// (probe only) probeWhere names the file and section of the guest address a in the
// MapFile call being patched: "<file> <section>", "<file> -" or "? -".
func (as *addressSpace) probeWhere(a uint64) string {
	name, sec, _ := as.probeLoc(a)
	return name + " " + sec
}

func (as *addressSpace) probeLoc(a uint64) (name, sec string, off uint64) {
	td := as.probeSrc.Probe
	if td == nil || a < as.probeAddr {
		return "?", "-", 0
	}
	off = as.probeSrc.ProbeOff + (a - as.probeAddr)
	sec = "-"
	for _, s := range td.ProbeSecs {
		if off >= s.Off && off < s.Off+s.Size {
			sec = s.Name
			if !s.Exec {
				sec += "(noexec)"
			}
			break
		}
	}
	return td.ProbeName, sec, off
}

var probeSamples = struct {
	sync.Mutex
	n map[string]int
}{n: map[string]int{}}

// probeGSUD2 counts a %gs site written as ud2 by file, section and reason, and logs
// the first 3 per file and section with 16 bytes of context on each side.
func (as *addressSpace) probeGSUD2(code []byte, base uint64, at, n int, why string, unsure bool) {
	name, sec, off := as.probeLoc(base + uint64(at))
	k := fmt.Sprintf("%s %s | %s", name, sec, why)
	if unsure {
		k += " (piece start)"
	}
	profkeys.Count("winstub gsud2 "+k, 0)
	if as.probeSite == nil {
		as.probeSite = map[uint64]string{}
	}
	as.probeSite[base+uint64(at)] = k
	probeSamples.Lock()
	c := probeSamples.n[name+" "+sec]
	probeSamples.n[name+" "+sec] = c + 1
	probeSamples.Unlock()
	if c < 3 {
		lo, hi := max(0, at-16), min(len(code), at+n+16)
		log.Printf("winstub: gsud2 sample %s+%#x %s, %s: % x [% x] % x", name, off, sec, why, code[lo:at], code[at:at+n], code[at+n:hi])
	}
}

// (probe only) probeNullCall logs a thread that jumped to a low address: the return
// address on its stack, the bytes before it, and for an in-place %gs call there
// (90 ff 14 25 slot) the slot, the trampoline it points to and the Thread field it
// loads, plus the thread's %gs base as the stub and the Sentry see it.
func (as *addressSpace) probeNullCall(t *thread, ctx *ctxBuf, rip uint64) {
	rsp := *ctx.u64(0x98)
	rb, ok := as.readStub(rsp, 8)
	if !ok {
		log.Printf("winstub: nullcall rip %#x rsp %#x: stack unreadable", rip, rsp)
		return
	}
	ret := binary.LittleEndian.Uint64(rb)
	code, _ := as.readStub(ret-16, 24)
	teb, tok := as.readTebSlot(t, stubasm.TebGS)
	log.Printf("winstub: nullcall rip %#x ret %#x bytes before|after: % x | gs: teb %#x (%v) given %#x want %#x; tramps %d", rip, ret, code, teb, tok, t.gsGiven, t.gsWant, as.gsTramps.Load())
	// The stub's view of the memory at %rdi (the ArtMethod whose entry point was
	// called), to compare with the Sentry's ("sentry: nullcall" lines).
	var regs [16]uint64
	for i := range regs {
		regs[i] = *ctx.u64(0x78 + uintptr(8*i))
	}
	log.Printf("winstub: nullcall regs rax %#x rcx %#x rdx %#x rbx %#x rsp %#x rbp %#x rsi %#x rdi %#x r8 %#x r9 %#x r10 %#x r11 %#x r12 %#x r13 %#x r14 %#x r15 %#x", regs[0], regs[1], regs[2], regs[3], regs[4], regs[5], regs[6], regs[7], regs[8], regs[9], regs[10], regs[11], regs[12], regs[13], regs[14], regs[15])
	rdi := regs[7]
	if b, ok := as.readStub(rdi-0x40, 0x100); ok {
		log.Printf("winstub: nullcall stub bytes at rdi %#x-0x40: % x", rdi, b)
	} else {
		log.Printf("winstub: nullcall stub bytes at rdi %#x-0x40: unreadable", rdi)
	}
	if b, ok := as.readStub(regs[12], 16); ok {
		log.Printf("winstub: nullcall stub bytes at r12 %#x: % x", regs[12], b)
	}
	pg := rdi &^ 0xfff
	if b, ok := as.readStub(pg, 4096); ok {
		nz := 0
		for _, c := range b {
			if c != 0 {
				nz++
			}
		}
		log.Printf("winstub: nullcall stub page %#x: %d nonzero bytes", pg, nz)
	} else {
		log.Printf("winstub: nullcall stub page %#x: unreadable", pg)
	}
	as.mu.Lock()
	if v := as.findView(rdi); v != nil {
		pd := "nil"
		if v.priv != nil {
			pd = fmt.Sprintf("{id %d shared %v kind %v src %d delta %#x size %#x}", v.priv.id, v.priv.shared, v.priv.kind, v.priv.srcID, v.priv.srcDelta, v.priv.size)
		}
		log.Printf("winstub: nullcall view at rdi: %#x-%#x sec %#x off %#x prot %#x priv %s sys %v lazy %v raw %v walk %v", v.lo, v.hi, v.sec, v.off, v.prot, pd, v.sys, v.lazy, v.raw, v.walk != nil)
	} else {
		log.Printf("winstub: nullcall view at rdi: none")
	}
	as.mu.Unlock()
	// The code the ArtMethod's entry point (and its data_, the JNI entry) leads to:
	// nterp called it and it went on to address 0 without a call.
	if eb, ok := as.readStub(rdi+0x10, 16); ok {
		as.probeCode(t, "data_ (rdi+0x10)", binary.LittleEndian.Uint64(eb[0:8]), teb)
		as.probeCode(t, "entry (rdi+0x18)", binary.LittleEndian.Uint64(eb[8:16]), teb)
	}
	if len(code) == 24 && code[8] == 0x90 && code[9] == 0xFF && code[10] == 0x14 && code[11] == 0x25 {
		slot := uint64(binary.LittleEndian.Uint32(code[12:16]))
		sv, sok := as.readStub(slot, 8)
		var entry uint64
		if sok {
			entry = binary.LittleEndian.Uint64(sv)
		}
		tr, _ := as.readStub(entry, gsTrampLen)
		mine := as.fsGet(slot, 8)
		off := int32(-1)
		for i := 0; i+7 <= len(tr); i++ {
			if tr[i] == 0x48 && tr[i+1] == 0x8B && tr[i+2] == 0x9B {
				off = int32(binary.LittleEndian.Uint32(tr[i+3:]))
				break
			}
		}
		var fv []byte
		if off >= 0 && teb != 0 {
			fv, _ = as.readStub(teb+uint64(off), 8)
		}
		as.mu.Lock()
		_, known := as.fsWhy[gsTrampKey(off)]
		as.mu.Unlock()
		log.Printf("winstub: nullcall in-place call: slot %#x holds % x (%v; Sentry's copy % x), trampoline % x, off %#x (known %v), Thread field % x", slot, sv, sok, mine, tr, off, known, fv)
	}
}

// (probe only) probeCode logs the stub's bytes at a, its view, and for a %gs
// jmp/call there (in place through a slot, or left as it is) the slot, the
// trampoline and the Thread field it loads.
func (as *addressSpace) probeCode(t *thread, what string, a, gsBase uint64) {
	b, ok := as.readStub(a-16, 48)
	if !ok {
		log.Printf("winstub: nullcall code %s %#x: unreadable", what, a)
		return
	}
	as.mu.Lock()
	vd := "none"
	if v := as.findView(a); v != nil {
		pd := "nil"
		if v.priv != nil {
			pd = fmt.Sprintf("{id %d shared %v kind %v src %d delta %#x}", v.priv.id, v.priv.shared, v.priv.kind, v.priv.srcID, v.priv.srcDelta)
		}
		vd = fmt.Sprintf("%#x-%#x off %#x prot %#x priv %s sys %v lazy %v raw %v walk %v", v.lo, v.hi, v.off, v.prot, pd, v.sys, v.lazy, v.raw, v.walk != nil)
	}
	why := as.fsWhy[a]
	as.mu.Unlock()
	log.Printf("winstub: nullcall code %s %#x: stub bytes [-16,+32): % x | % x; view %s; fsWhy %q", what, a, b[:16], b[16:], vd, why)
	c := b[16:]
	field := func(off uint64) string {
		fv, ok := as.readStub(gsBase+off, 8)
		if !ok {
			return "unreadable"
		}
		return fmt.Sprintf("%#x", binary.LittleEndian.Uint64(fv))
	}
	switch {
	case c[0] == 0x90 && c[1] == 0xFF && (c[2] == 0x14 || c[2] == 0x24) && c[3] == 0x25:
		slot := uint64(binary.LittleEndian.Uint32(c[4:8]))
		sv, sok := as.readStub(slot, 8)
		var entry uint64
		if sok {
			entry = binary.LittleEndian.Uint64(sv)
		}
		tr, _ := as.readStub(entry, gsTrampLen)
		off := int64(-1)
		for i := 0; i+7 <= len(tr); i++ {
			if tr[i] == 0x48 && tr[i+1] == 0x8B && tr[i+2] == 0x9B {
				off = int64(binary.LittleEndian.Uint32(tr[i+3:]))
				break
			}
		}
		fd := "-"
		if off >= 0 {
			fd = field(uint64(off))
		}
		log.Printf("winstub: nullcall code %s: in-place %%gs jmp/call: slot %#x holds %#x (%v; Sentry's copy % x), trampoline % x, off %#x, Thread field (gs %#x) %s", what, slot, entry, sok, as.fsGet(slot, 8), tr, off, gsBase, fd)
	case c[0] == 0x65 && c[1] == 0xFF && (c[2] == 0x14 || c[2] == 0x24) && c[3] == 0x25:
		off := uint64(binary.LittleEndian.Uint32(c[4:8]))
		log.Printf("winstub: nullcall code %s: %%gs jmp/call left as it is, off %#x, Thread field (gs %#x) %s", what, off, gsBase, field(off))
	}
}

// probeLowN counts the low faults probeLowFault logged, sandbox-wide (probe only).
var probeLowN atomic.Int32

// (probe only) probeLowFault logs a read or write fault below 16 MiB from executable
// file text that goes to the Sentry (zygote: SEGV_MAPERR at 0x100002 in boot.oat's
// InetAddressHolder.init+19): registers, the stub's bytes around rip (the Sentry logs
// the original bytes, "sentry: lowfault"), the ud2/syscall sites recorded near rip,
// the veneers of the jumps there, and in-place %gs jumps/calls with their Thread field.
func (as *addressSpace) probeLowFault(t *thread, ctx *ctxBuf, rip, addr, kind uint64) {
	as.mu.Lock()
	v := as.findView(rip)
	vd := "none"
	var vlo, vhi uint64
	if v != nil {
		pd := "nil"
		if v.priv != nil {
			pd = fmt.Sprintf("{id %d shared %v kind %v src %d delta %#x}", v.priv.id, v.priv.shared, v.priv.kind, v.priv.srcID, v.priv.srcDelta)
		}
		vd = fmt.Sprintf("%#x-%#x off %#x prot %#x priv %s sys %v lazy %v raw %v walk %v", v.lo, v.hi, v.off, v.prot, pd, v.sys, v.lazy, v.raw, v.walk != nil)
		vlo, vhi = v.lo, v.hi
	}
	as.mu.Unlock()
	if v == nil || v.prot&protX == 0 || v.rwx() {
		return
	}
	if probeLowN.Add(1) > 3 {
		return
	}
	p := func(f string, a ...any) { log.Printf("winstub: lowfault "+f, a...) }
	var regs [16]uint64
	for i := range regs {
		regs[i] = *ctx.u64(0x78 + uintptr(8*i))
	}
	gs, gok := as.readTebSlot(t, stubasm.TebGS)
	p("rip %#x addr %#x kind %d mode rewrite=%v: rax %#x rcx %#x rdx %#x rbx %#x rsp %#x rbp %#x rsi %#x rdi %#x r8 %#x r9 %#x r10 %#x r11 %#x r12 %#x r13 %#x r14 %#x r15 %#x; gs teb slot %#x (%v) given %#x want %#x; view %s",
		rip, addr, kind, as.p.fsRewrite, regs[0], regs[1], regs[2], regs[3], regs[4], regs[5], regs[6], regs[7], regs[8], regs[9], regs[10], regs[11], regs[12], regs[13], regs[14], regs[15], gs, gok, t.gsGiven, t.gsWant, vd)
	lo, hi := max(rip-256, vlo), min(rip+256, vhi)
	b, ok := as.readStub(lo, int(hi-lo))
	if !ok {
		p("stub bytes [%#x,%#x): unreadable", lo, hi)
		return
	}
	for a := lo; a < hi; a += 64 {
		e := min(a+64, hi)
		p("stub %#x rip%+d:% x", a, int64(a)-int64(rip), b[a-lo:e-lo])
	}
	as.mu.Lock()
	var recs []string
	for a := lo; a < hi; a++ {
		var r []string
		if w, ok := as.fsWhy[a]; ok {
			r = append(r, fmt.Sprintf("fsWhy %q", w))
		}
		if o, ok := as.fsUD2[a]; ok {
			r = append(r, fmt.Sprintf("fsUD2 orig % x", o))
		}
		if as.ud2Sites[a] {
			r = append(r, "ud2Site")
		}
		if s, ok := as.siteCache[a]; ok {
			r = append(r, fmt.Sprintf("syscall site nr %d entry %#x", s.nr, s.entry))
		}
		if ra, ok := as.restartAt[a]; ok {
			r = append(r, fmt.Sprintf("restartAt %#x", ra))
		}
		if s, ok := as.probeSite[a]; ok {
			r = append(r, "gsud2 "+s)
		}
		if len(r) > 0 {
			recs = append(recs, fmt.Sprintf("%#x rip%+d: %s", a, int64(a)-int64(rip), strings.Join(r, "; ")))
		}
	}
	as.mu.Unlock()
	for _, r := range recs {
		p("record %s", r)
	}
	// Jumps out of the view (veneers) and in-place %gs jumps/calls in the window.
	for i := 0; i+8 <= len(b); i++ {
		a := lo + uint64(i)
		switch {
		case b[i] == 0xE9 && i+5 <= len(b):
			tgt := a + 5 + uint64(int64(int32(binary.LittleEndian.Uint32(b[i+1:]))))
			if (tgt < vlo || tgt >= vhi) && tgt < 0x80000000 {
				vb, _ := as.readStub(tgt, 96)
				p("jmp at %#x rip%+d -> %#x: % x", a, int64(a)-int64(rip), tgt, vb)
			}
		case b[i] == 0x90 && b[i+1] == 0xFF && (b[i+2] == 0x14 || b[i+2] == 0x24) && b[i+3] == 0x25:
			as.probeCode(t, fmt.Sprintf("(lowfault, rip%+d)", int64(a)-int64(rip)), a, gs)
		}
	}
}
