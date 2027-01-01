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
	"errors"
	"fmt"
	"log"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"

	pkgcontext "gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/hostcommit"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
)

// Name is the platform's name in runsc's --platform flag.
const Name = "winstub"

// Platform implements platform.Platform with stub processes.
//
// Address range. Guest addresses run from stubasm.GuestMin (0x400000, above the
// regions Windows maps at fixed low addresses and below which the trap table,
// trampolines and veneers live) up to stubasm.GuestMax (0x6FFF_8000_0000, where the
// per-thread control pages start). Two holes remain inside: KUSER_SHARED_DATA at
// 0x7FFE0000 and one more page below 0x7FFEC000; the platform cannot express
// holes, so the first Switch in an address space reserves [0x7FFE0000,0x7FFF0000)
// as a sealed PROT_NONE mapping in the memory manager.
//
// Threads. Every stub process has one debugger goroutine, locked to its OS thread
// (Windows delivers debug events only to the thread that created the process); it
// handles faults and unpatched syscalls briefly and never blocks on the Sentry.
// Each platform context owns one stub thread; the task goroutine that calls
// Switch waits for the thread's request on its own.
type Platform struct {
	platform.NoCPUPreemptionDetection
	platform.NoCPUNumbers

	scans         scanCache
	texts         textCache
	veneers       veneerRegistry
	active        atomic.Int32 // contexts inside Switch
	tokens        atomic.Int32 // spinning tokens held (decideSpin)
	maxTokens     int32
	denied        atomic.Int32 // contexts that found no token free since the last handover
	xmask         uint64
	fsRewrite     bool // the %fs base is never in the CPU (CPU without FSGSBASE or forced)
	fsVeneers     bool // %fs sites are rewritten into veneers that use TebFS: every site in rewrite mode, in native mode those a lost base would not fault on (ADR 0058)
	fpSize        int
	stubPath      string
	image         []byte
	ntSet, ntWait uint64
	ntTerm        uint64
	ntSetInfo     uint64

	// Emptied stubs of released address spaces (recycle_windows.go); recycleMu
	// guards them and closed.
	recycleMu               sync.Mutex
	closed                  bool
	recycled                []*addressSpace
	nRecycled, nRecycleFail atomic.Uint64
	sandbox                 *sandbox // how stub processes are created (WINSTUB_SANDBOX)
	tripwire                bool     // the stubs register an instrumentation callback that catches unpatched syscalls (on unless WINSTUB_TRIPWIRE=0)
	// preRepair (native mode): at each debug event, the other threads in guest code
	// continue through their %fs repair routine (results 3r; WINSTUB_FSPREREPAIR=0 turns it off).
	preRepair bool
	// fsPoison (rewrite mode, WINSTUB_FSPOISON=1, CI only): every return gives the CPU
	// a poisoned %fs base (ADR 0075); fsSample (native mode, WINSTUB_FSSAMPLE=0 turns it
	// off): one return per fsSampleGap per address space does.
	fsPoison, fsSample bool
	demote             *demoter // sleeping guest threads that lose priority (demote_windows.go); nil when off
}

// New creates the platform.
func New(opts platform.Options) (*Platform, error) {
	// ADR 0020: guests of CPUs without FSGSBASE get their %fs instructions
	// rewritten; WINSTUB_FSMODE=native|rewrite forces a mode. Native mode also
	// rewrites the sites a lost base would not fault on (ADR 0058, fsVeneers).
	hasFS := stubasm.HasFSGSBASE()
	rewrite := !hasFS
	switch m := os.Getenv("WINSTUB_FSMODE"); m {
	case "":
	case "rewrite":
		rewrite = true
	case "native":
		if !hasFS {
			return nil, errors.New("winstub: WINSTUB_FSMODE=native, but the CPU lacks FSGSBASE")
		}
		rewrite = false
	default:
		return nil, fmt.Errorf("winstub: WINSTUB_FSMODE=%q: want native or rewrite", m)
	}
	if !reserveCreate {
		log.Printf("winstub: WINSTUB_RESERVE_CREATE=0: stubs are created by CreateProcess, guest range from %#x (ADR 0035)", stubasm.GuestMin)
	}
	if err := pNtSetEvent.Find(); err != nil {
		return nil, err
	}
	if err := pNtWaitSingle.Find(); err != nil {
		return nil, err
	}
	if err := pNtTerminateThread.Find(); err != nil {
		return nil, err
	}
	if err := pNtSetInfoProcess.Find(); err != nil {
		return nil, err
	}
	// The FP state format follows what the OS enabled (ADR 0056): xsave with the
	// XCR0 mask when OSXSAVE is set, fxsave (512 bytes) only when it is not. The
	// guest's CPUID runs natively, so on an XSAVE host it uses AVX whatever the
	// Sentry's feature set says, and a 512-byte state lost the upper registers
	// over signal frames and fork. WINSTUB_FPMODE=fxsave is therefore ignored
	// where XSAVE is on.
	fxsave := !cpuid.HostFeatureSet().UseXsave()
	fpSize, _ := cpuid.HostFeatureSet().ExtendedStateSize()
	fpSize -= cpuid.HostFeatureSet().AMXExtendedStateSize()
	switch m := os.Getenv("WINSTUB_FPMODE"); m {
	case "", "xsave":
		if fxsave && m != "" {
			return nil, errors.New("winstub: WINSTUB_FPMODE=xsave, but the CPU lacks XSAVE")
		}
	case "fxsave":
		if !fxsave {
			log.Printf("winstub: WINSTUB_FPMODE=fxsave ignored: the OS enabled XSAVE, the FP state follows XCR0 (ADR 0056)")
		}
	default:
		return nil, fmt.Errorf("winstub: WINSTUB_FPMODE=%q: want xsave or fxsave", m)
	}
	if fpSize > stubasm.XsaveSize {
		return nil, fmt.Errorf("winstub: xsave area of %d bytes does not fit", fpSize)
	}
	var xmask uint64 // xgetbv would fault without XSAVE
	if !fxsave {
		xmask = stubasm.XSaveMask()
	}
	log.Printf("winstub: FP state %s, %d bytes, mask %#x", map[bool]string{false: "xsave", true: "fxsave"}[fxsave], fpSize, xmask)
	stubPath, err := stubFile(stubImage())
	if err != nil {
		return nil, err
	}
	sb, err := parseSandbox()
	if err != nil {
		return nil, err
	}
	// Translated processes (ADR 0049) need the native %fs mode: they run their
	// application from a code cache that no rewrite of %fs instructions reaches.
	mm.TranslatedSupported = !rewrite
	poison := rewrite && os.Getenv("WINSTUB_FSPOISON") == "1"
	if poison && !hasFS {
		log.Printf("winstub: WINSTUB_FSPOISON=1 ignored: the CPU lacks FSGSBASE")
		poison = false
	} else if poison {
		log.Printf("winstub: WINSTUB_FSPOISON=1: every return poisons the %%fs base (census, ADR 0075)")
	}
	p := &Platform{
		sandbox:   sb,
		maxTokens: int32(envInt("WINSTUB_TOKENS", max(1, runtime.NumCPU()/2))),
		xmask:     xmask,
		fsRewrite: rewrite,
		fsVeneers: true, // (always: %gs sites are rewritten in both modes, ADR 0086; WINSTUB_FSVENEERS=0 is gone)
		fpSize:    int(fpSize),
		stubPath:  stubPath,
		image:     stubasm.Image(rewrite, fxsave, poison),
		ntSet:     uint64(pNtSetEvent.Addr()),
		ntWait:    uint64(pNtWaitSingle.Addr()),
		ntTerm:    uint64(pNtTerminateThread.Addr()),
		ntSetInfo: uint64(pNtSetInfoProcess.Addr()),
		tripwire:  envOn("WINSTUB_TRIPWIRE", true), // on in releases too (owner, 2026-11-30)
		// (the census re-poisons through the pre-repair pass)
		preRepair: (!rewrite || poison) && envOn("WINSTUB_FSPREREPAIR", true),
		fsPoison:  poison,
		fsSample:  !rewrite && envOn("WINSTUB_FSSAMPLE", true),
	}
	p.demote = newDemoter(envInt("WINSTUB_DEMOTE_MS", 100), envInt("WINSTUB_DEMOTE_PRIO", demotePrio))
	if os.Getenv("WINSTUB_PRIOBOOST") == "1" {
		enableBoost()
	}
	if dir := os.Getenv("WINSTUB_TEXTCACHE_DIR"); dir != "" && textCacheOn {
		p.openTextDisk(dir) // (before any patch: it reserves the shared veneers of its entries)
	}
	if sb.variant != sbOff {
		if err := p.selfTest(); err != nil {
			p.Close()
			return nil, err
		}
	}
	return p, nil
}

// selfTestHook replaces the stub creation of selfTest (tests only).
var selfTestHook func() error

// selfTest starts one stub under the selected sandbox, so that a host where it
// does not work fails at start, not in the guest. The stub is kept for the
// first address space.
func (p *Platform) selfTest() error {
	var as *addressSpace
	var err error
	if selfTestHook != nil {
		err = selfTestHook()
	} else {
		as, err = p.newASRetry()
	}
	if err != nil {
		return errors.New(selfTestMessage(p.sandbox.variant, err))
	}
	if as != nil { // (nil: the hook passed)
		p.recycleMu.Lock()
		p.recycled = append(p.recycled, as)
		p.recycleMu.Unlock()
	}
	return nil
}

// selfTestMessage is the error of a start whose self-test failed.
func selfTestMessage(v sandboxVariant, err error) string {
	msg := fmt.Sprintf("winstub: start-up check: cannot start a stub process under the %s sandbox: %v", v, err)
	switch v {
	case sbAppContainer:
		msg += "; set WINSTUB_SANDBOX=lockdown to run stubs under the lockdown token instead (ADR 0054)"
	case sbLockdown:
		msg += "; WINSTUB_SANDBOX=off starts stubs with the user's token (for diagnosis only)"
	}
	return msg + antivirusHint(err)
}

// Close ends the recycled stubs. The stub file stays for the next start
// (stubFile).
func (p *Platform) Close() {
	p.texts.disk.close() // (flushes the text cache on disk, ADR 0067)
	p.recycleMu.Lock()
	p.closed = true
	recycled := p.recycled
	p.recycled = nil
	p.recycleMu.Unlock()
	for _, as := range recycled {
		as.kill()
	}
	p.sandbox.close()
}

// SupportsAddressSpaceIO implements platform.Platform.
func (*Platform) SupportsAddressSpaceIO() bool { return false }

// HaveGlobalMemoryBarrier implements platform.Platform. FlushProcessWriteBuffers
// only covers the Sentry's own threads, not the stubs.
func (*Platform) HaveGlobalMemoryBarrier() bool { return false }

// GlobalMemoryBarrier implements platform.Platform.
func (*Platform) GlobalMemoryBarrier() error { return errUnsupported }

// MapUnit implements platform.Platform: views are mapped as whole ranges.
func (*Platform) MapUnit() uint64 { return 0 }

// MinUserAddress implements platform.Platform.
func (*Platform) MinUserAddress() hostarch.Addr { return hostarch.Addr(stubasm.GuestMin) }

// MaxUserAddress implements platform.Platform.
func (*Platform) MaxUserAddress() hostarch.Addr { return hostarch.Addr(stubasm.GuestMax) }

// NewAddressSpace implements platform.Platform. A new stub process takes 4 to 6 ms
// to start with the reserved creation (results 3z). opts.DisableSyscallPatching is ignored: an unpatched syscall
// would reach the Windows kernel.
func (p *Platform) NewAddressSpace(opts platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	n := asRequests.Add(1)
	if f := TestStartFails.Load(); f > 0 && n > f {
		reportStartFailure(fmt.Errorf("winstub: injected stub start failure (TestStartFails, address space %d)", n))
		return nil, linuxerr.ENOMEM
	}
	if as := p.takeRecycled(); as != nil {
		return as, nil
	}
	as, err := p.newASRetry()
	if err != nil {
		// The cause goes to the log; the guest gets ENOMEM (fork, clone, execve), as
		// on a Linux host out of memory. A plain error would reach the syscall's
		// errno conversion, which panics on an error without an errno.
		reportStartFailure(err)
		return nil, linuxerr.ENOMEM
	}
	return as, nil
}

// asRequests counts NewAddressSpace calls. TestStartFails, when above 0 (test
// harnesses only: sentryguest), makes every call after that many fail as a stub
// that cannot start does (ADR 0074's forced test).
var asRequests, TestStartFails atomic.Int64

// AddressSpaceRequests returns how many address spaces were asked for.
func AddressSpaceRequests() int64 { return asRequests.Load() }

// newASRetry starts a stub; one that does not come up (a rare loader stall) is
// tried again.
func (p *Platform) newASRetry() (*addressSpace, error) {
	var err error
	for try := 0; try < 3; try++ {
		var as *addressSpace
		if as, err = p.newAS(); err == nil {
			return as, nil
		}
		debugf("NewAddressSpace attempt %d: %v", try+1, err)
	}
	// A start can fail while the page file grows (commit refused although the
	// limit is not at its largest yet, ADR 0074): wait for it, up to 10 s.
	for start := time.Now(); time.Since(start) < 10*time.Second && hostcommit.LimitGrowing(); {
		time.Sleep(100 * time.Millisecond)
		var as *addressSpace
		if as, err = p.newAS(); err == nil {
			return as, nil
		}
		debugf("NewAddressSpace while the commit limit grows: %v", err)
	}
	return nil, err
}

var (
	startReportMu   sync.Mutex
	lastStartReport time.Time // when reportStartFailure last wrote
)

// reportStartFailure writes why a stub process could not be started to stderr
// (the engine's .err file), at most every 10 s. The kernel turns any
// NewAddressSpace error into ENOMEM ("creating process: out of memory", or an
// exec failing with ENOMEM in the guest) and logs the cause only to the debug
// log. A caller that skips the write waits for one in progress: its error
// may end runsc before the line is out.
func reportStartFailure(err error) {
	startReportMu.Lock()
	defer startReportMu.Unlock()
	if !lastStartReport.IsZero() && time.Since(lastStartReport) < 10*time.Second {
		return
	}
	lastStartReport = time.Now()
	log.Print(startFailureMessage(err))
}

func startFailureMessage(err error) string {
	msg := fmt.Sprintf("winstub: cannot start a stub process (the guest sees out of memory): %v", err)
	return msg + antivirusHint(err)
}

// antivirusHint is what to add to a start failure caused by a blocked stub executable.
func antivirusHint(err error) string {
	if errors.Is(err, windows.ERROR_VIRUS_INFECTED) || errors.Is(err, windows.ERROR_VIRUS_DELETED) {
		return "; an antivirus program blocked the stub executable (Microsoft Defender: see Protection history)"
	}
	return ""
}

// NewContext implements platform.Platform.
func (p *Platform) NewContext(pkgcontext.Context) platform.Context {
	c := &winContext{}
	c.intr.Dst = c
	return c
}

// SeccompInfo implements platform.Platform.
func (*Platform) SeccompInfo() platform.SeccompInfo {
	return platform.StaticSeccompInfo{PlatformName: Name}
}

// ConcurrencyCount implements platform.Platform.
func (*Platform) ConcurrencyCount() int { return runtime.NumCPU() }

type constructor struct{}

func (constructor) New(opts platform.Options) (platform.Platform, error) { return New(opts) }

func (constructor) PrecompiledSeccompInfo() []platform.SeccompInfo { return nil }

func init() {
	platform.Register(Name, constructor{})
	// Executables load low (0x1000_0000 + up to 256 MiB), within rel32 reach of the
	// stub's veneers; Linux's 2/3 of the address space is out of reach.
	arch.PIELoadBase, arch.PIELoadRand = 0x1000_0000, 0x1000_0000
	// A page fault is a debugger round trip (0.1 to 0.4 ms): fork and execve map
	// memory up front.
	mm.EagerForkCopyLimit = 8 << 20
	mm.EagerExecMap = true
	// Data in an executable segment is not patched (ADR 0029).
	mm.TextDataHints = true
}
