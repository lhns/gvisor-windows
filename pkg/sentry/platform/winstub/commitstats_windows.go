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
	"fmt"
	"hash/maphash"
	"math/bits"
	"os"
	"unsafe"

	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
)

// What the address spaces commit on the host (runsc memdump; node
// platform-stub-commit-per-process). A pagefile-backed section is charged to the
// system commit in full when it is created, once however many views map it, so
// what each guest process costs is the sections only it holds, the committed parts
// of its stub and veneer areas, and the Sentry's own maps for it.

// privKind says what a private section holds.
type privKind uint8

const (
	privText     privKind = iota // text patched here (a cache miss, or the cache off)
	privCached                   // a cached patch's section, shared with the cache
	privReloc                    // a cached section relocated: a copy with rel32 fields set again (fixedCopy)
	privOwned                    // a copy of a cached section made to patch it in place (ownPriv)
	privData                     // a read-only mapping of a file that is not the memory file, copied
	privLazyFile                 // the original text of a lazily patched file, copied (ADR 0047)
	privRaw                      // unpatched executable memory, copied (ADR 0049)
	privKinds
)

var privKindNames = [privKinds]string{"text patched here", "cached text (shared)", "relocated copies", "owned copies", "read-only copies", "lazy file text", "raw copies"}

// commitStats turns on the content hashes of the private sections (for the
// duplicates): with the memory dump (RUNSC_MEM_DUMP=1) or WINSTUB_COMMIT_STATS=1.
var (
	commitStats = envOn("WINSTUB_COMMIT_STATS", os.Getenv("RUNSC_MEM_DUMP") == "1")
	sumSeed     = maphash.MakeSeed()
)

// contentSum is the hash of a private section's content, 0 if commitStats is off.
func contentSum(b []byte) uint64 {
	if !commitStats {
		return 0
	}
	return maphash.Bytes(sumSeed, b) | 1
}

// CommitStats returns the commit of the live address spaces, by part, as lines for
// the memory dump ("" while no address space is live).
func CommitStats() []string {
	liveMu.Lock()
	defer liveMu.Unlock()
	if len(live) == 0 {
		return nil
	}
	type kindSum struct {
		n     int
		bytes uint64
	}
	var (
		n, busy, dead             int
		kinds                     [privKinds]kindSum
		sharedSeen                = map[uint64]uint64{} // shared section id -> size
		dupKey                    = map[[2]uint64]int{} // (kind, content hash or src/delta) -> copies
		dupSize                   = map[[2]uint64]uint64{}
		relocSrc                  = map[uint64]map[uint64]bool{} // relocated: source id -> deltas
		area, fbig, ctlThreads    uint64
		maxPriv                   uint64
		views, privs              int
		entries                   [16]int
		fsVen, relAt, shared, vhd int
		bytesEst                  uint64
		relocPages, relocFixPages uint64
		ovArea                    uint64
		areaPage                  = map[[2]uint64]int{} // (page index, content hash) -> address spaces
	)
	mapNames := [...]string{"siteCache", "restartAt", "ud2Sites", "fsCache", "fsUD2", "fsSplit", "fsWhy", "fsHits", "tails", "tailExact", "heads", "textData", "edges", "tracer"}
	for as := range live {
		n++
		if as.dead.Load() {
			dead++
		}
		if !as.mu.TryLock() {
			busy++ // (a hang may hold it: the dump must not wait)
			continue
		}
		var own uint64
		for _, p := range as.privs {
			privs++
			if p.shared || p.kind == privCached {
				if _, ok := sharedSeen[p.id]; !ok {
					sharedSeen[p.id] = p.size
				}
				kinds[privCached].n++
				continue
			}
			k := &kinds[p.kind]
			k.n++
			k.bytes += p.size
			own += p.size
			var key [2]uint64
			switch {
			case p.kind == privReloc:
				relocPages += (p.size + 4095) >> 12
				relocFixPages += uint64(p.fixPages)
				key = [2]uint64{uint64(privReloc)<<56 | p.srcID, p.srcDelta}
				if relocSrc[p.srcID] == nil {
					relocSrc[p.srcID] = map[uint64]bool{}
				}
				relocSrc[p.srcID][p.srcDelta] = true
			case p.sum != 0:
				key = [2]uint64{uint64(p.kind) << 56, p.sum}
			default:
				continue
			}
			dupKey[key]++
			dupSize[key] = p.size
		}
		maxPriv = max(maxPriv, own)
		views += len(as.views)
		for i, l := range []int{len(as.siteCache), len(as.restartAt), len(as.ud2Sites), len(as.fsCache), len(as.fsUD2), len(as.fsSplit), len(as.fsWhy), len(as.fsHits), len(as.tails), len(as.tailExact), len(as.heads), len(as.textData), len(as.edges), len(as.tracer)} {
			entries[i] += l
		}
		for _, p := range as.fsPending {
			entries[3] += len(p.m) // (not yet in fsCache: held by the stored delta, not by as)
		}
		for _, b := range as.fsUD2 {
			bytesEst += uint64(len(b))
		}
		for _, b := range as.fsSplit {
			bytesEst += uint64(len(b))
		}
		for _, b := range as.tails {
			bytesEst += uint64(len(b))
		}
		for _, b := range as.heads {
			bytesEst += uint64(len(b))
		}
		for _, s := range as.fsWhy {
			bytesEst += uint64(len(s))
		}
		fsVen += len(as.fsVen)
		relAt += len(as.relAt)
		shared += len(as.shared)
		vhd += len(as.vheld)
		if as.fbigView != nil {
			fbig += as.gcommit - stubasm.FSBig
		}
		as.mu.Unlock()
		as.areaMu.Lock()
		if areaCommitAll {
			area += stubasm.AreaHi - stubasm.AreaLo // (committed whole)
		}
		for i, w := range as.areaPages {
			for ; w != 0; w &= w - 1 {
				area += areaPageSize
				if commitStats {
					pg := uint64(i*64 + bits.TrailingZeros64(w))
					b := unsafe.Slice((*byte)(unsafe.Add(as.areaView, pg*areaPageSize)), areaPageSize)
					areaPage[[2]uint64{pg, maphash.Bytes(sumSeed, b)}]++
				}
			}
		}
		for _, w := range as.ovPages {
			for ; w != 0; w &= w - 1 {
				area += areaPageSize
				ovArea += areaPageSize
			}
		}
		as.areaMu.Unlock()
		as.tmu.Lock()
		for _, t := range as.slots {
			if t != nil {
				ctlThreads++
			}
		}
		as.tmu.Unlock()
	}
	seen := n - busy
	if seen == 0 {
		return []string{fmt.Sprintf("winstub commit: %d address spaces, all busy", n)}
	}
	mb := func(b uint64) float64 { return float64(b) / (1 << 20) }
	per := func(b uint64) float64 { return mb(b) / float64(seen) }
	var own uint64
	for _, k := range kinds {
		own += k.bytes
	}
	var sharedBytes uint64
	for _, s := range sharedSeen {
		sharedBytes += s
	}
	var vused, vheld uint64
	for as := range live {
		vused, vheld = as.p.veneers.stats()
		break
	}
	out := []string{fmt.Sprintf("winstub commit: %d address spaces (%d dead, %d busy, not counted); per address space: own private sections %.3f MB (largest %.2f MB), stub area %.3f MB (shared veneer overflow %.3f), %%fs veneer area %.3f MB, control area %.3f MB (%d thread slots); shared text sections %d, %.1f MB in all",
		n, dead, busy, per(own), mb(maxPriv), per(area), per(ovArea), per(fbig), per(ctlThreads*stubasm.ThreadRegion), ctlThreads, len(sharedSeen), mb(sharedBytes))}
	out = append(out, fmt.Sprintf("winstub shared veneers: %d KiB handed out, %d KiB held (area %d KiB, overflow %d KiB)",
		vused>>10, vheld>>10, (veneerTop-stubasm.VeneersShared)>>10, (veneerTop2-stubasm.VeneersShared2)>>10))
	line := "winstub commit sections by kind (count, MB in all, MB per address space):"
	for i, k := range kinds {
		if k.n > 0 {
			line += fmt.Sprintf(" %s %d %.1f %.3f;", privKindNames[i], k.n, mb(k.bytes), per(k.bytes))
		}
	}
	out = append(out, line)
	// Copies of the same content (or the same relocation of one cached section): what
	// one section per content would save.
	var dupN [privKinds]int
	var dupB [privKinds]uint64
	var distinct [privKinds]int
	for key, c := range dupKey {
		k := key[0] >> 56
		distinct[k]++
		if c > 1 {
			dupN[k] += c - 1
			dupB[k] += uint64(c-1) * dupSize[key]
		}
	}
	line = "winstub commit duplicates (distinct contents, extra copies, MB they hold):"
	for i := range kinds {
		if distinct[i] > 0 {
			line += fmt.Sprintf(" %s %d %d %.1f;", privKindNames[i], distinct[i], dupN[i], mb(dupB[i]))
		}
	}
	if len(relocSrc) > 0 {
		deltas := 0
		for _, d := range relocSrc {
			deltas += len(d)
		}
		line += fmt.Sprintf(" relocated: %d cached sources at %d distinct deltas;", len(relocSrc), deltas)
	}
	if relocPages > 0 {
		line += fmt.Sprintf(" relocated copies: %d of %d pages hold a fixed rel32;", relocFixPages, relocPages)
	}
	if !commitStats {
		line += " (content hashes off: WINSTUB_COMMIT_STATS=1)"
	}
	out = append(out, line)
	if len(areaPage) > 0 {
		// The committed stub-area pages by part, and how many are byte-identical to
		// the same page of another address space (one shared section could hold them).
		parts := []struct {
			name   string
			lo, hi uint64
		}{{"trap table", stubasm.TrapPtrs, stubasm.TrapCode}, {"trap code", stubasm.TrapCode, stubasm.StubCode}, {"stub code", stubasm.StubCode, stubasm.Veneers}, {"veneers", stubasm.Veneers, stubasm.VeneersShared}, {"shared veneers", stubasm.VeneersShared, stubasm.FSVeneers}, {"%fs veneers", stubasm.FSVeneers, stubasm.AreaHi}}
		line = "winstub commit stub area pages (committed in all, identical to another address space's):"
		for _, pt := range parts {
			var all, same int
			for k, c := range areaPage {
				a := stubasm.AreaLo + k[0]*areaPageSize
				if a >= pt.lo && a < pt.hi {
					all += c
					if c > 1 {
						same += c
					}
				}
			}
			line += fmt.Sprintf(" %s %d %d;", pt.name, all, same)
		}
		out = append(out, line)
	}
	// The Sentry's per-address-space state: entries in all and a rough size (the Go
	// heap per address space is the better measure; these say which part grows).
	line = fmt.Sprintf("winstub commit maps (entries per address space): views %.1f, private sections %.1f,", float64(views)/float64(seen), float64(privs)/float64(seen))
	var est uint64
	sizes := [...]uintptr{unsafe.Sizeof(siteInfo{}), 8, 1, unsafe.Sizeof(fsKey{}) + 8, 24, 24, 16, 4, 24, 1, 24, unsafe.Sizeof(textInfo{}), unsafe.Sizeof(edge{}), unsafe.Sizeof(tracerByte{})}
	for i, name := range mapNames {
		line += fmt.Sprintf(" %s %.1f,", name, float64(entries[i])/float64(seen))
		est += uint64(entries[i]) * (8 + uint64(sizes[i])) * 2 // (key, value, about half the buckets used)
	}
	est += bytesEst + uint64(fsVen)*(8+uint64(unsafe.Sizeof(fsVenInfo{}))) + uint64(relAt)*uint64(unsafe.Sizeof(relRec{})) + uint64(shared)*uint64(unsafe.Sizeof(sharedRec{})) + uint64(vhd)*32
	line += fmt.Sprintf(" fsVen %.1f, relAt %.1f, shared veneers %.1f, veneer holds %.1f; about %.3f MB per address space",
		float64(fsVen)/float64(seen), float64(relAt)/float64(seen), float64(shared)/float64(seen), float64(vhd)/float64(seen), per(est))
	return append(out, line)
}
