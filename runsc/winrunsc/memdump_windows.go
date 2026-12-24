// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package winrunsc

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"runtime/pprof"
	"sort"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/gofer/winhost"
	"gvisor.dev/gvisor/pkg/sentry/hostcommit"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform/winstub"
	susage "gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/runsc/boot"
	"gvisor.dev/gvisor/runsc/flag"
)

// Memory diagnostics (docs/results/1v-engine-memory.md): with RUNSC_MEM_DUMP=1
// in the environment of `runsc run`, `runsc memdump [-free] <id> <prefix>`
// (or `runsc memdump -stacks <id> <prefix>`, which writes only <prefix>.stacks.txt:
// the goroutines and the winstub state, for a hang; docs/results/3e-engine-hang.md)
// makes the sandbox write <prefix>.txt (Go runtime, process counters, the
// committed regions of the process by kind, the memory file) and
// <prefix>.heap.pprof, and the GVISOR_PROFSTATS counters if they are on. -free calls FreeOSMemory after that and writes the
// counters again. Off by default: the op is refused without the variable.
var memDumpEnabled = os.Getenv("RUNSC_MEM_DUMP") == "1"

var started = time.Now()

func memDumpCmd(args []string) int {
	fs := flag.NewFlagSet("memdump", flag.ContinueOnError)
	free := fs.Bool("free", false, "call FreeOSMemory after the dump and write the counters again")
	stacks := fs.Bool("stacks", false, "write only the goroutines and the winstub state (a hang)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 2 {
		usage()
		return 2
	}
	r, err := call(fs.Arg(0), &request{Op: "memdump", Path: fs.Arg(1), Free: *free, Stacks: *stacks})
	if err != nil {
		return fatalf("container %q: %v", fs.Arg(0), err)
	}
	if !r.OK {
		return fatalf("%s", r.Err)
	}
	return 0
}

func writeMemDump(l *boot.Loader, prefix string, free, stacks bool) error {
	if !memDumpEnabled {
		return fmt.Errorf("memdump needs RUNSC_MEM_DUMP=1 in the environment of the sandbox")
	}
	if stacks {
		return writeStacks(prefix + ".stacks.txt")
	}
	w, err := os.Create(prefix + ".txt")
	if err != nil {
		return err
	}
	defer w.Close()
	// Counters first: the heap profile allocates.
	memCounters(w, l)
	dumpProfStats(w) // cumulative; consecutive dumps give the counts of what ran between them
	if h, err := os.Create(prefix + ".heap.pprof"); err == nil {
		pprof.Lookup("heap").WriteTo(h, 0)
		h.Close()
	}
	if free {
		debug.FreeOSMemory()
		fmt.Fprintln(w, "===== after FreeOSMemory")
		memCounters(w, l)
	}
	return nil
}

// writeStacks writes the goroutines, then the winstub state. The goroutines are
// written and synced first: DumpState takes the platform's locks, which a hang may hold.
func writeStacks(path string) error {
	w, err := os.Create(path)
	if err != nil {
		return err
	}
	defer w.Close()
	fmt.Fprintf(w, "uptime %.1f s\n", time.Since(started).Seconds())
	pprof.Lookup("goroutine").WriteTo(w, 2)
	fmt.Fprintln(w, "===== winstub state")
	w.Sync()
	winstub.DumpState(w)
	return nil
}

const mb = 1 << 20

func memCounters(w io.Writer, l *boot.Loader) {
	fmt.Fprintf(w, "uptime %.1f s, %d goroutines, GOGC=%q GOMEMLIMIT=%q\n", time.Since(started).Seconds(), runtime.NumGoroutine(), os.Getenv("GOGC"), os.Getenv("GOMEMLIMIT"))
	ov, ends, last := winhost.WatchStats()
	fmt.Fprintf(w, "winhost watch: %d overflows, %d ended (last: %q)\n", ov, ends, last)
	n, rel := boot.IdleHeapReleases()
	en, emb := boot.FileCacheEvictions()
	fmt.Fprintf(w, "idle heap release: %d times, %d MB free heap returned\n", n, rel)
	// (all zero when the floor is off: RUNSC_COMMIT_FLOOR_MB=0)
	c := hostcommit.Stats()
	fmt.Fprintf(w, "commit floor: crossings %d, heap releases %d, refused processes %d, extents %d, lowest headroom %d MB, headroom %d MB, floor %d MB, largest limit %d MB, reserve %d MB\n",
		c.Crossings, c.HeapReleases, c.RefusedProcesses, c.RefusedExtents, c.LowestHeadroomMB, c.HeadroomMB, c.FloorMB, c.LargestLimitMB, c.ReserveMB)
	fmt.Fprintf(w, "idle file cache eviction: %d times, %d MB of cache held before them\n", en, emb)
	if s := winstub.TextCacheStats(); s != "" {
		fmt.Fprintf(w, "winstub text cache: %s\n", s)
	}
	for _, l := range winstub.CommitStats() {
		fmt.Fprintln(w, l)
	}
	var pi performanceInformation
	pi.cb = uint32(unsafe.Sizeof(pi))
	if r, _, _ := procGetPerformanceInfo.Call(uintptr(unsafe.Pointer(&pi)), uintptr(pi.cb)); r != 0 {
		fmt.Fprintf(w, "system: commit %d MB of %d, %d processes, %d handles\n", pi.commitTotal*pi.pageSize/mb, pi.commitLimit*pi.pageSize/mb, pi.processCount, pi.handleCount)
	}

	var pmc processMemoryCountersEx
	pmc.cb = uint32(unsafe.Sizeof(pmc))
	if r, _, err := procGetProcessMemoryInfo.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&pmc)), uintptr(pmc.cb)); r == 0 {
		fmt.Fprintf(w, "process: GetProcessMemoryInfo: %v\n", err)
	} else {
		fmt.Fprintf(w, "process: working set %d MB (peak %d), private %d MB (peak commit %d)\n",
			pmc.workingSetSize/mb, pmc.peakWorkingSetSize/mb, pmc.privateUsage/mb, pmc.peakPagefileUsage/mb)
	}

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	fmt.Fprintf(w, "go: Sys %d MB, held (Sys-HeapReleased) %d MB; HeapSys %d, HeapInuse %d, HeapAlloc %d, HeapIdle %d, HeapReleased %d MB; StackSys %d, MSpanSys %d, GCSys %d, OtherSys %d MB; NextGC %d MB, NumGC %d, TotalAlloc %d MB\n",
		ms.Sys/mb, (ms.Sys-ms.HeapReleased)/mb, ms.HeapSys/mb, ms.HeapInuse/mb, ms.HeapAlloc/mb, ms.HeapIdle/mb, ms.HeapReleased/mb,
		ms.StackSys/mb, ms.MSpanSys/mb, ms.GCSys/mb, ms.OtherSys/mb, ms.NextGC/mb, ms.NumGC, ms.TotalAlloc/mb)

	mf := l.MemoryFile()
	st := mf.HostMemoryStats()
	resident, _ := mf.TotalUsage()
	fmt.Fprintf(w, "memfile: size %d MB, %d extents committed (%d MB), resident in runsc %d MB, waste %d MB\n",
		mf.TotalSize()/mb, st.LiveExtents, st.LiveExtents*2, resident/mb, st.Waste/mb)
	fmt.Fprint(w, "memfile used by kind:")
	for k, n := range st.ByKind {
		fmt.Fprintf(w, " %s %d MB", kindNames[k], n/mb)
	}
	fmt.Fprintln(w)
	regions(w, st)
}

var kindNames = [...]string{susage.System: "system", susage.Anonymous: "anonymous", susage.PageCache: "page cache",
	susage.Tmpfs: "tmpfs", susage.Ramdiskfs: "ramdiskfs", susage.Mapped: "mapped"}

// regions walks the address space of the process and sums committed memory
// and working set by kind, and lists the largest private allocations.
func regions(w io.Writer, st pgalloc.HostMemoryStats) {
	const (
		memCommit  = 0x1000
		memPrivate = 0x20000
		memMapped  = 0x40000
		memImage   = 0x1000000
	)
	inMemfile := func(a uintptr) bool {
		for _, c := range st.Chunks {
			if a >= c[0] && a < c[1] {
				return true
			}
		}
		return false
	}
	type sum struct{ commit, ws uint64 }
	kinds := map[string]*sum{}
	allocs := map[uintptr]*sum{}
	for a := uintptr(0x10000); a < 0x7FFFFFFF0000; {
		var mbi windows.MemoryBasicInformation
		if windows.VirtualQuery(a, &mbi, unsafe.Sizeof(mbi)) != nil || mbi.RegionSize == 0 {
			break
		}
		next := mbi.BaseAddress + mbi.RegionSize
		if mbi.State == memCommit {
			var k string
			switch {
			case mbi.Type == memImage:
				k = "image"
			case mbi.Type == memMapped && inMemfile(mbi.BaseAddress):
				k = "mapped: memory file"
			case mbi.Type == memMapped:
				k = "mapped: other (erofs image, ...)"
			default:
				k = "private (Go heap and the rest)"
			}
			ws := workingSet(mbi.BaseAddress, mbi.RegionSize)
			if kinds[k] == nil {
				kinds[k] = &sum{}
			}
			kinds[k].commit += uint64(mbi.RegionSize)
			kinds[k].ws += ws
			if mbi.Type == memPrivate {
				if allocs[mbi.AllocationBase] == nil {
					allocs[mbi.AllocationBase] = &sum{}
				}
				allocs[mbi.AllocationBase].commit += uint64(mbi.RegionSize)
				allocs[mbi.AllocationBase].ws += ws
			}
		}
		if next <= a {
			break
		}
		a = next
	}
	names := make([]string, 0, len(kinds))
	for k := range kinds {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		fmt.Fprintf(w, "region %-34s committed %6d MB, working set %6d MB\n", k, kinds[k].commit/mb, kinds[k].ws/mb)
	}
	bases := make([]uintptr, 0, len(allocs))
	for b := range allocs {
		bases = append(bases, b)
	}
	sort.Slice(bases, func(i, j int) bool { return allocs[bases[i]].commit > allocs[bases[j]].commit })
	for i, b := range bases {
		if i == 15 || allocs[b].commit < mb {
			break
		}
		fmt.Fprintf(w, "private allocation %#x committed %d MB, working set %d MB\n", b, allocs[b].commit/mb, allocs[b].ws/mb)
	}
}

// workingSet returns how many bytes of [addr, addr+n) are in the working set.
func workingSet(addr, n uintptr) uint64 {
	type wsEx struct{ va, attrs uintptr }
	const batch = 1 << 14
	pages := n / 4096
	entries := make([]wsEx, min(pages, batch))
	var res uint64
	for i := uintptr(0); i < pages; i += batch {
		m := min(batch, pages-i)
		for j := uintptr(0); j < m; j++ {
			entries[j] = wsEx{va: addr + (i+j)*4096}
		}
		if r, _, _ := procQueryWorkingSetEx.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&entries[0])), m*unsafe.Sizeof(entries[0])); r == 0 {
			return 0
		}
		for j := uintptr(0); j < m; j++ {
			res += uint64(entries[j].attrs&1) * 4096
		}
	}
	return res
}

type processMemoryCountersEx struct {
	cb                         uint32
	pageFaultCount             uint32
	peakWorkingSetSize         uintptr
	workingSetSize             uintptr
	quotaPeakPagedPoolUsage    uintptr
	quotaPagedPoolUsage        uintptr
	quotaPeakNonPagedPoolUsage uintptr
	quotaNonPagedPoolUsage     uintptr
	pagefileUsage              uintptr
	peakPagefileUsage          uintptr
	privateUsage               uintptr
}

// performanceInformation is PERFORMANCE_INFORMATION (psapi).
type performanceInformation struct {
	cb                                                 uint32
	commitTotal, commitLimit, commitPeak               uintptr
	physicalTotal, physicalAvailable, systemCache      uintptr
	kernelTotal, kernelPaged, kernelNonpaged, pageSize uintptr
	handleCount, processCount, threadCount             uint32
}

var (
	procGetPerformanceInfo   = modK32.NewProc("K32GetPerformanceInfo")
	modK32                   = windows.NewLazySystemDLL("kernel32.dll")
	procGetProcessMemoryInfo = modK32.NewProc("K32GetProcessMemoryInfo")
	procQueryWorkingSetEx    = modK32.NewProc("K32QueryWorkingSetEx")
)
