// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package hostcommit

import (
	"encoding/binary"
	"fmt"
	golog "log"
	"math"
	"os"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	mib = 1 << 20

	defaultFloorMB   = 640
	defaultReserveMB = 0

	// growthWindow is how recently the current commit limit must have grown for
	// LimitGrowing.
	growthWindow = 10 * time.Second
	// largestRefresh is how often the largest limit is read again while the
	// headroom is below twice the floor.
	largestRefresh = time.Minute

	systemPageFileInformationEx = 144
)

var (
	modK32                = windows.NewLazySystemDLL("kernel32.dll")
	procGlobalMemoryState = modK32.NewProc("GlobalMemoryStatusEx")
)

// memoryStatusEx is MEMORYSTATUSEX.
type memoryStatusEx struct {
	length                                      uint32
	memoryLoad                                  uint32
	totalPhys, availPhys                        uint64
	totalPageFile, availPageFile                uint64
	totalVirtual, availVirtual, availExtVirtual uint64
}

// memInfo is the system's commit and physical memory, in bytes.
type memInfo struct {
	commit, limit, physical uint64
}

// The memory limits of runsc's (innermost) job: JOB_OBJECT_LIMIT_JOB_MEMORY
// and JOB_OBJECT_LIMIT_PROCESS_MEMORY, 0 if not set. GlobalMemoryStatusEx does
// not show them (ullAvailPageFile stays the system's), so the headroom is the
// smaller of the system's and the job's (headroom below).
var jobMemLimit, procMemLimit atomic.Uint64

// jobLimit is whether any of them is set.
func jobLimit() bool { return jobMemLimit.Load() > 0 || procMemLimit.Load() > 0 }

// jobMemoryLimits returns the job and per-process memory limits of the job the
// calling process is in (0: none, or not in a job). A nil job handle names the
// innermost job; limits of outer jobs are not seen.
func jobMemoryLimits() (job, proc uint64) {
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	if err := windows.QueryInformationJobObject(0, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), nil); err != nil {
		return 0, 0
	}
	if info.BasicLimitInformation.LimitFlags&windows.JOB_OBJECT_LIMIT_JOB_MEMORY != 0 {
		job = uint64(info.JobMemoryLimit)
	}
	if info.BasicLimitInformation.LimitFlags&windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY != 0 {
		proc = uint64(info.ProcessMemoryLimit)
	}
	return job, proc
}

// readJobLimit reads the job limits anew and logs a change.
func readJobLimit() {
	j, p := jobMemoryLimits()
	oj, op := jobMemLimit.Swap(j), procMemLimit.Swap(p)
	if oj != j || op != p {
		golog.Printf("commit floor: job memory limit %d MB, per-process limit %d MB (0: none): the headroom is the smaller of the system's and the limit's", j/mib, p/mib)
	}
}

const (
	jobObjectMemoryUsageInformation    = 28
	jobObjectLimitViolationInformation = 13
)

var (
	jobUseSourceLogged atomic.Bool
	jobCommitBytes     atomic.Uint64
)

// jobCommit returns the memory the job has committed: JobObjectMemoryUsageInformation
// (JobMemory, PeakJobMemoryUsed), or, where that fails, the JobMemory field of
// JobObjectLimitViolationInformation (u64 at offset 56 of JOBOBJECT_LIMIT_VIOLATION_INFORMATION).
func jobCommit() (uint64, bool) {
	var mu struct{ JobMemory, PeakJobMemoryUsed uint64 }
	if err := windows.QueryInformationJobObject(0, jobObjectMemoryUsageInformation,
		uintptr(unsafe.Pointer(&mu)), uint32(unsafe.Sizeof(mu)), nil); err == nil {
		if jobUseSourceLogged.CompareAndSwap(false, true) {
			golog.Printf("commit floor: the job's commit is read with JobObjectMemoryUsageInformation")
		}
		return mu.JobMemory, true
	}
	var v [128]byte
	if err := windows.QueryInformationJobObject(0, jobObjectLimitViolationInformation,
		uintptr(unsafe.Pointer(&v[0])), uint32(len(v)), nil); err != nil {
		if jobUseSourceLogged.CompareAndSwap(false, true) {
			golog.Printf("commit floor: the job's commit cannot be read (%v)", err)
		}
		return 0, false
	}
	if jobUseSourceLogged.CompareAndSwap(false, true) {
		golog.Printf("commit floor: the job's commit is read with JobObjectLimitViolationInformation")
	}
	return binary.LittleEndian.Uint64(v[56:]), true
}

var procGetProcessMemoryInfo = modK32.NewProc("K32GetProcessMemoryInfo")

// privateUsage returns the commit of this process (PROCESS_MEMORY_COUNTERS_EX.PrivateUsage).
func privateUsage() (uint64, bool) {
	var c struct {
		cb, pageFaults                                                               uint32
		peakWS, ws, peakPaged, paged, peakNonPaged, nonPaged, pagefile, peakPagefile uintptr
		private                                                                      uintptr
	}
	c.cb = uint32(unsafe.Sizeof(c))
	if r, _, _ := procGetProcessMemoryInfo.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&c)), uintptr(c.cb)); r == 0 {
		return 0, false
	}
	return uint64(c.private), true
}

// headroomNow is the room left: against the largest limit, and, under a job memory
// limit, against the job's (the smaller counts).
func headroomNow(largest uint64, mi memInfo) int64 {
	sys := int64(largest) - int64(mi.commit)
	var jl, jc, pl, pu uint64
	if jl = jobMemLimit.Load(); jl > 0 {
		jc, _ = jobCommit()
		jobCommitBytes.Store(jc)
	}
	if pl = procMemLimit.Load(); pl > 0 {
		pu, _ = privateUsage()
	}
	return limitedHeadroom(sys, jl, jc, pl, pu)
}

// readMem reads the commit charge and limit with GlobalMemoryStatusEx, which is
// cheap (GetPerformanceInfo walks every process for its handle counts).
func readMem() (memInfo, bool) {
	var ms memoryStatusEx
	ms.length = uint32(unsafe.Sizeof(ms))
	r, _, _ := procGlobalMemoryState.Call(uintptr(unsafe.Pointer(&ms)))
	if r == 0 {
		return memInfo{}, false
	}
	return memInfo{commit: ms.totalPageFile - ms.availPageFile, limit: ms.totalPageFile, physical: ms.totalPhys}, true
}

// The monitor's state, read by Stats and LimitGrowing.
var (
	started atomic.Bool
	running atomic.Bool

	headroomBytes, floorBytes, largestBytes atomic.Int64
	lowestHeadroom                          atomic.Int64 // since Start
	reserveBytes                            atomic.Uint64
	crossings, heapReleases                 atomic.Uint64

	// curLimit is the last commit limit seen and lastGrowth when it last rose
	// (Unix ns).
	curLimit   atomic.Uint64
	lastGrowth atomic.Int64
)

func fillStats(s *Snapshot) {
	if !running.Load() {
		return
	}
	s.Running = true
	s.Crossings = crossings.Load()
	s.HeapReleases = heapReleases.Load()
	s.LowestHeadroomMB = lowestHeadroom.Load() / mib
	s.HeadroomMB = headroomBytes.Load() / mib
	s.FloorMB = floorBytes.Load() / mib
	s.LargestLimitMB = largestBytes.Load() / mib
	s.ReserveMB = reserveBytes.Load() / mib
	s.JobCommitMB = jobCommitBytes.Load() / mib
}

// noteLimit records the current commit limit, and when it rose.
func noteLimit(limit uint64) {
	if old := curLimit.Swap(limit); limit > old {
		lastGrowth.Store(time.Now().UnixNano())
	}
}

// LimitGrowing returns whether the commit limit may still rise to the largest
// one soon: it is below it and has grown in the last 10 s (a page file grows in
// steps, and Windows can refuse a commit meanwhile). False if the monitor does
// not run. It reads the limit anew: it is for failure paths.
func LimitGrowing() bool {
	if !running.Load() || jobLimit() {
		return false // (a job limit does not grow)
	}
	mi, ok := readMem()
	if !ok {
		return false
	}
	limit := mi.limit
	noteLimit(limit)
	return limit < uint64(largestBytes.Load()) && time.Since(time.Unix(0, lastGrowth.Load())) < growthWindow
}

func envMB(name string, def int) int {
	if v, ok := os.LookupEnv(name); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
			return n
		}
	}
	return def
}

// reserve is runsc's reserve of heap: allocated and touched, so that it is
// committed; dropped at a crossing. Only the heap worker uses it.
var reserve []byte

// The heap jobs (release, drop and build the reserve) run on a goroutine of
// their own, in the order the monitor hands them over: with thousands of
// goroutines a collection or a release can take minutes, and the monitor must
// keep sampling meanwhile.
type heapKind int

const (
	heapRelease heapKind = iota
	heapDrop
	heapBuild
)

type heapJob struct {
	kind heapKind
	size int // heapBuild
}

var (
	heapMu    sync.Mutex
	heapJobs  []heapJob
	heapWake  = make(chan struct{}, 1)
	heapBusy  atomic.Int32 // release jobs queued or running
	heapStart sync.Once
)

// queueHeap hands a job to the heap worker. A release is skipped while another
// is queued or running.
func queueHeap(j heapJob) {
	heapStart.Do(func() { go heapWorker() })
	if j.kind == heapRelease && !heapBusy.CompareAndSwap(0, 1) {
		return
	}
	heapMu.Lock()
	heapJobs = append(heapJobs, j)
	heapMu.Unlock()
	select {
	case heapWake <- struct{}{}:
	default:
	}
}

func heapWorker() {
	for range heapWake {
		for {
			heapMu.Lock()
			if len(heapJobs) == 0 {
				heapMu.Unlock()
				break
			}
			j := heapJobs[0]
			heapJobs = heapJobs[1:]
			heapMu.Unlock()

			start := time.Now()
			var what string
			switch j.kind {
			case heapRelease:
				what = "heap release"
				debug.FreeOSMemory()
				heapReleases.Add(1)
				heapBusy.Store(0)
			case heapDrop:
				what = "reserve drop"
				dropReserve()
				runtime.GC()
				// Does the scavenger return the dropped reserve's spans? Two lines say.
				for _, d := range []time.Duration{time.Second, 10 * time.Second} {
					time.AfterFunc(d, func() {
						golog.Printf("commit floor: %v after the reserve drop's collection: %s, reserve held %d MB", d, heapState(), reserveBytes.Load()/mib)
					})
				}
			case heapBuild:
				what = "reserve build"
				buildReserve(j.size)
			}
			if d := time.Since(start); d > time.Second {
				golog.Printf("commit floor: %s took %v", what, d.Round(time.Millisecond))
			}
		}
	}
}

func buildReserve(n int) {
	b := make([]byte, n)
	for i := 0; i < len(b); i += 4096 {
		b[i] = 1
	}
	reserve = b
	reserveBytes.Store(uint64(n))
}

func dropReserve() {
	reserve = nil
	reserveBytes.Store(0)
}

// Start starts the monitor (once; runsc calls it, not the test harnesses).
// RUNSC_COMMIT_FLOOR_MB (default 640; 0: no floor, no monitor) is the floor's
// base, RUNSC_COMMIT_RESERVE_MB (0: none, the default; an in-heap reserve if set) the reserve, and
// RUNSC_COMMIT_HEAP_RELEASE=0 turns the release of the free heap off.
func Start() {
	floorMB := envMB("RUNSC_COMMIT_FLOOR_MB", defaultFloorMB)
	if floorMB == 0 || !started.CompareAndSwap(false, true) {
		return
	}
	reserveMB := envMB("RUNSC_COMMIT_RESERVE_MB", defaultReserveMB)
	cfg := config{reserve: reserveMB > 0, release: os.Getenv("RUNSC_COMMIT_HEAP_RELEASE") != "0"}
	base := int64(floorMB) * mib

	mi, ok := readMem()
	if !ok {
		golog.Printf("commit floor: GlobalMemoryStatusEx failed, no floor")
		return
	}
	limit := mi.limit
	curLimit.Store(limit)
	largest, desc, err := largestLimit(mi)
	if err != nil {
		golog.Printf("commit floor: the largest commit limit is unknown (%v); using the current limit at each sample", err)
		largest, desc = 0, "unknown"
	}
	largest = max(largest, limit)
	largestBytes.Store(int64(largest))
	readJobLimit()
	jobDesc := "no job memory limit"
	if jobLimit() {
		jobDesc = fmt.Sprintf("job memory limit %d MB, per-process limit %d MB: the headroom is the smaller of the system's and the limit's", jobMemLimit.Load()/mib, procMemLimit.Load()/mib)
	}
	golog.Printf("commit floor: largest limit %d MB (%s), current limit %d MB, %s, floor base %d MB, reserve %d MB, heap release %v",
		largest/mib, desc, limit/mib, jobDesc, floorMB, reserveMB, cfg.release)

	lowestHeadroom.Store(headroomNow(largest, mi))
	running.Store(true)
	go monitor(cfg, base, reserveMB*mib, largest, err != nil)
}

// heapState describes the Go heap's free and returned memory (runtime/metrics),
// for the log lines of a crossing.
func heapState() string {
	s := []metrics.Sample{{Name: "/memory/classes/heap/released:bytes"}, {Name: "/memory/classes/heap/free:bytes"}}
	metrics.Read(s)
	var r, f uint64
	if s[0].Value.Kind() == metrics.KindUint64 {
		r = s[0].Value.Uint64()
	}
	if s[1].Value.Kind() == metrics.KindUint64 {
		f = s[1].Value.Uint64()
	}
	return fmt.Sprintf("heap released %d MB, free %d MB", r/mib, f/mib)
}

// monitor samples the commit charge until the process ends.
func monitor(cfg config, base int64, reserveSize int, largest uint64, queryFailed bool) {
	// The reserve is built off runsc's startup path, by the heap worker.
	var s state
	if cfg.reserve {
		queueHeap(heapJob{kind: heapBuild, size: reserveSize})
		s.reserveHeld = true
	}
	samples := []metrics.Sample{{Name: "/gc/heap/goal:bytes"}, {Name: "/gc/heap/live:bytes"}}
	lastRead, lastJobRead := time.Now(), time.Now()
	// minuteStart and minuteCrossings: the crossings of the current minute, logged
	// when there were any (a floor that flaps shows as several a minute).
	minuteStart, minuteCrossings := time.Now(), crossings.Load()
	var refusedP, refusedE uint64 // counts at the start of the crossing
	for {
		mi, ok := readMem()
		if !ok {
			time.Sleep(slowInterval)
			continue
		}
		now := time.Now()
		commit, limit := mi.commit, mi.limit
		noteLimit(limit)

		metrics.Read(samples)
		var goal, live uint64
		if samples[0].Value.Kind() == metrics.KindUint64 {
			goal = samples[0].Value.Uint64()
		}
		if samples[1].Value.Kind() == metrics.KindUint64 {
			live = samples[1].Value.Uint64()
		}
		floor := base + int64(max(goal, live)-live)

		headroom := headroomNow(largest, mi)
		// (job limits are read once a minute wherever the headroom is: one that
		// appears is far below the system's, which may keep the headroom high)
		if now.Sub(lastJobRead) >= largestRefresh {
			lastJobRead = now
			readJobLimit()
		}
		if (queryFailed || headroom < 2*floor) && now.Sub(lastRead) >= largestRefresh {
			lastRead = now
			if l, _, err := largestLimit(mi); err == nil {
				largest, queryFailed = l, false
			} else if !queryFailed {
				queryFailed = true
				golog.Printf("commit floor: the largest commit limit is unknown (%v); using the current limit at each sample", err)
			}
		}
		if queryFailed {
			largest = limit
		}
		largest = max(largest, limit)
		largestBytes.Store(int64(largest))
		headroom = headroomNow(largest, mi)
		headroomBytes.Store(headroom)
		floorBytes.Store(floor)
		if headroom < lowestHeadroom.Load() {
			lowestHeadroom.Store(headroom)
		}

		var acts []action
		prev := s
		s, acts = step(cfg, s, now, headroom, floor, floor-base)
		for _, a := range acts {
			switch a {
			case actCross:
				refusedP, refusedE = refusedProcesses.Load(), refusedExtents.Load()
				crossings.Add(1)
				loggedRefusal.Store(false)
				below.Store(true)
				golog.Printf("commit floor: crossed: headroom %d MB, floor %d MB (base %d + heap %d), commit %d MB, limit %d MB, largest limit %d MB, job commit %d MB, %s",
					headroom/mib, floor/mib, base/mib, (floor-base)/mib, commit/mib, limit/mib, largest/mib, jobCommitBytes.Load()/mib, heapState())
			case actRelease:
				queueHeap(heapJob{kind: heapRelease})
			case actDropReserve:
				queueHeap(heapJob{kind: heapDrop})
			case actUncross:
				below.Store(false)
				golog.Printf("commit floor: back above after %v: lowest headroom %d MB, overshoot %d MB past the floor, refused %d processes and %d extents, %s",
					now.Sub(prev.since).Round(time.Millisecond), prev.lowest/mib, max(0, floor-prev.lowest)/mib,
					refusedProcesses.Load()-refusedP, refusedExtents.Load()-refusedE, heapState())
			case actBuildReserve:
				queueHeap(heapJob{kind: heapBuild, size: reserveSize})
			case actLogBelow:
				golog.Printf("commit floor: still below after %v: headroom %d MB, lowest %d MB, floor %d MB, refused %d processes and %d extents so far, %s",
					now.Sub(s.since).Round(time.Millisecond), headroom/mib, s.lowest/mib, floor/mib,
					refusedProcesses.Load()-refusedP, refusedExtents.Load()-refusedE, heapState())
			}
		}
		if now.Sub(minuteStart) >= time.Minute {
			if n := crossings.Load() - minuteCrossings; n > 0 {
				golog.Printf("commit floor: %d crossings in the last minute (%d in all)", n, crossings.Load())
			}
			minuteStart, minuteCrossings = now, crossings.Load()
		}
		time.Sleep(interval(headroom, floor))
	}
}

// pageFile is one entry of SystemPageFileInformationEx, in pages.
type pageFile struct {
	name                  string
	total, inUse, maximum uint64
}

// queryPageFiles returns the system's page files.
func queryPageFiles() ([]pageFile, error) {
	size := 4096
	for try := 0; try < 8; try++ {
		buf := make([]byte, size)
		var ret uint32
		err := windows.NtQuerySystemInformation(systemPageFileInformationEx, unsafe.Pointer(&buf[0]), uint32(len(buf)), &ret)
		if err == windows.STATUS_INFO_LENGTH_MISMATCH {
			size = max(int(ret), 2*size)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("NtQuerySystemInformation(SystemPageFileInformationEx): %w", err)
		}
		return parsePageFiles(buf), nil
	}
	return nil, fmt.Errorf("NtQuerySystemInformation(SystemPageFileInformationEx): buffer too small")
}

// parsePageFiles decodes the x64 SYSTEM_PAGEFILE_INFORMATION_EX entries: next
// offset u32 @0, total pages @4, in use @8, peak @12, the name's UNICODE_STRING
// @16 (length u16, buffer pointer @24), minimum @32, maximum @36.
func parsePageFiles(buf []byte) []pageFile {
	var pfs []pageFile
	base := uint64(uintptr(unsafe.Pointer(&buf[0])))
	for off := 0; off+40 <= len(buf); {
		e := buf[off:]
		pf := pageFile{
			total:   uint64(binary.LittleEndian.Uint32(e[4:])),
			inUse:   uint64(binary.LittleEndian.Uint32(e[8:])),
			maximum: uint64(binary.LittleEndian.Uint32(e[36:])),
		}
		n := int(binary.LittleEndian.Uint16(e[16:])) / 2
		// The name's buffer lies after the entries, in buf.
		if p := binary.LittleEndian.Uint64(e[24:]); p >= base && p-base+uint64(2*n) <= uint64(len(buf)) {
			u := make([]uint16, n)
			for i := range u {
				u[i] = binary.LittleEndian.Uint16(buf[p-base+uint64(2*i):])
			}
			pf.name = windows.UTF16ToString(u)
		}
		pfs = append(pfs, pf)
		next := int(binary.LittleEndian.Uint32(e[0:]))
		if next == 0 {
			break
		}
		off += next
	}
	return pfs
}

// freeBytes returns the free space of the volume of the page file name
// (`\??\C:\pagefile.sys`).
func freeBytes(name string) (uint64, bool) {
	name = strings.TrimPrefix(name, `\??\`)
	if len(name) < 3 || name[1] != ':' || name[2] != '\\' {
		return 0, false
	}
	p, err := windows.UTF16PtrFromString(name[:3])
	if err != nil {
		return 0, false
	}
	var avail, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(p, &avail, &total, &free); err != nil {
		return 0, false
	}
	return avail, true
}

// largestLimit returns the largest commit limit the system can reach: physical
// memory plus each page file at its maximum (where its volume has the room), and
// a description of its parts. mi is a current sample.
func largestLimit(mi memInfo) (uint64, string, error) {
	pfs, err := queryPageFiles()
	if err != nil {
		return 0, "", err
	}
	page := uint64(os.Getpagesize())
	sum := mi.physical
	desc := fmt.Sprintf("physical %d MB", sum/mib)
	for _, pf := range pfs {
		free, known := freeBytes(pf.name)
		if !known {
			free = math.MaxUint64 / 2 // volume unknown: the maximum
		}
		c := pageFileLimit(pf.total*page, pf.maximum*page, free)
		sum += c
		desc += fmt.Sprintf(" + %s %d MB", pf.name, c/mib)
		if c != pf.maximum*page {
			desc += fmt.Sprintf(" (limited by free space, maximum %d MB)", pf.maximum*page/mib)
		}
	}
	return sum, desc, nil
}
