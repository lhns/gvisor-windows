// S10: what Windows maps below 4 MiB in a stub process (winstub's PE, started as winstub
// starts it), and whether the process still starts when that is released
// (non-PIE executables linked by lld load at 0x200000).
package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

var (
	k32       = syscall.NewLazyDLL("kernel32.dll")
	pVQ       = k32.NewProc("VirtualQueryEx")
	pVF       = k32.NewProc("VirtualFreeEx")
	pMapped   = k32.NewProc("K32GetMappedFileNameW")
	ntdll     = syscall.NewLazyDLL("ntdll.dll")
	pUnmap    = ntdll.NewProc("NtUnmapViewOfSection")
	pResume   = k32.NewProc("ResumeThread")
	pExitCode = k32.NewProc("GetExitCodeProcess")
	pInitAttr = k32.NewProc("InitializeProcThreadAttributeList")
	pUpdAttr  = k32.NewProc("UpdateProcThreadAttribute")
	pNtQIP    = ntdll.NewProc("NtQueryInformationProcess")
	pNtQIT    = ntdll.NewProc("NtQueryInformationThread")
	pSuspend  = k32.NewProc("SuspendThread")
	pGetCtx   = k32.NewProc("GetThreadContext")
	pWaitDbg  = k32.NewProc("WaitForDebugEvent")
	pContDbg  = k32.NewProc("ContinueDebugEvent")
)

type mbi struct {
	Base, AllocBase uintptr
	AllocProt       uint32
	Part            uint16
	_               uint16
	Size            uintptr
	State, Prot     uint32
	Type            uint32
	_               uint32
}

func dump(h syscall.Handle, lo, hi uintptr) {
	for a := lo; a < hi; {
		var m mbi
		r, _, _ := pVQ.Call(uintptr(h), a, uintptr(unsafe.Pointer(&m)), unsafe.Sizeof(m))
		if r == 0 {
			break
		}
		if m.State != 0x10000 {
			var name [512]uint16
			pMapped.Call(uintptr(h), m.Base, uintptr(unsafe.Pointer(&name[0])), 512)
			fmt.Printf("  %#x-%#x state %#x prot %#x type %#x allocbase %#x allocprot %#x %s\n", m.Base, m.Base+m.Size, m.State, m.Prot, m.Type, m.AllocBase, m.AllocProt, syscall.UTF16ToString(name[:]))
		}
		a = m.Base + m.Size
	}
}

// stubPE is pe.Stub's image (pkg/sentry/platform/winstub/pe) with `jmp $` as its
// entry code, so the process idles at its entry once the loader is done.
func stubPE(dllChars, fileChars uint16, base uint64, sizeOfImage uint32) []byte {
	code := []byte{0xEB, 0xFE}
	const hdrSize = 0x200
	b := make([]byte, hdrSize+0x200)
	le := binary.LittleEndian
	copy(b, "MZ")
	le.PutUint32(b[0x3C:], 0x40)
	copy(b[0x40:], "PE\x00\x00")
	c := b[0x44:]
	le.PutUint16(c[0:], 0x8664)
	le.PutUint16(c[2:], 1)
	le.PutUint16(c[16:], 0xF0)
	le.PutUint16(c[18:], fileChars)
	o := b[0x58:]
	le.PutUint16(o[0:], 0x20B)
	le.PutUint32(o[4:], 0x200)
	le.PutUint32(o[16:], 0x1000)
	le.PutUint32(o[20:], 0x1000)
	le.PutUint64(o[24:], base)
	le.PutUint32(o[32:], 0x1000)
	le.PutUint32(o[36:], 0x200)
	le.PutUint16(o[40:], 6)
	le.PutUint16(o[48:], 6)
	le.PutUint32(o[56:], sizeOfImage)
	le.PutUint32(o[60:], hdrSize)
	le.PutUint16(o[68:], 2)
	le.PutUint16(o[70:], dllChars)
	le.PutUint64(o[72:], 0x40000)
	le.PutUint64(o[80:], 0x4000)
	le.PutUint64(o[88:], 0x100000)
	le.PutUint64(o[96:], 0x1000)
	le.PutUint32(o[108:], 16)
	sh := b[0x58+0xF0:]
	copy(sh, ".text")
	le.PutUint32(sh[8:], uint32(len(code)))
	le.PutUint32(sh[12:], 0x1000)
	le.PutUint32(sh[16:], 0x200)
	le.PutUint32(sh[20:], hdrSize)
	le.PutUint32(sh[36:], 0x60000020)
	copy(b[hdrSize:], code)
	return b
}

// release frees or unmaps every allocation that starts in [lo,hi).
func release(h syscall.Handle, lo, hi uintptr) {
	for a := lo; a < hi; {
		var m mbi
		if r, _, _ := pVQ.Call(uintptr(h), a, uintptr(unsafe.Pointer(&m)), unsafe.Sizeof(m)); r == 0 {
			break
		}
		if m.State != 0x10000 && m.AllocBase >= lo && m.AllocBase == m.Base {
			switch m.Type {
			case 0x40000:
				r, _, _ := pUnmap.Call(uintptr(h), m.AllocBase)
				fmt.Printf("  NtUnmapViewOfSection(%#x) = %#x\n", m.AllocBase, r)
			case 0x20000:
				r, _, err := pVF.Call(uintptr(h), m.AllocBase, 0, 0x8000)
				fmt.Printf("  VirtualFreeEx(%#x) = %d %v\n", m.AllocBase, r, err)
			default:
				fmt.Printf("  %#x type %#x left alone\n", m.AllocBase, m.Type)
			}
		}
		a = m.Base + m.Size
	}
}

// idleAtEntry resumes the process and reports whether its main thread is
// spinning at the image entry 2 s later (the loader finished).
func idleAtEntry(pi syscall.ProcessInformation, debugged bool) string {
	pResume.Call(uintptr(pi.Thread))
	if debugged {
		pump(2 * time.Second)
	} else {
		syscall.WaitForSingleObject(pi.Process, 2000)
	}
	var code uint32
	pExitCode.Call(uintptr(pi.Process), uintptr(unsafe.Pointer(&code)))
	if code != 259 {
		return fmt.Sprintf("exited %#x", code)
	}
	pSuspend.Call(uintptr(pi.Thread))
	ctx := make([]byte, 1232+16)
	off := (16 - uintptr(unsafe.Pointer(&ctx[0]))%16) % 16
	c := ctx[off:]
	binary.LittleEndian.PutUint32(c[48:], 0x100001) // CONTEXT_CONTROL
	pGetCtx.Call(uintptr(pi.Thread), uintptr(unsafe.Pointer(&c[0])))
	rip := binary.LittleEndian.Uint64(c[248:])
	syscall.TerminateProcess(pi.Process, 0)
	if debugged {
		pump(500 * time.Millisecond)
	}
	return fmt.Sprintf("running, rip %#x", rip)
}

// startFlags starts cmd suspended; mitigation, if not zero, is passed as
// PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY.
func startFlags(cmd string, flags uint32, mitigation uint64) syscall.ProcessInformation {
	cl, _ := syscall.UTF16PtrFromString(cmd)
	var si struct {
		syscall.StartupInfo
		attrs uintptr
	}
	si.Cb = uint32(unsafe.Sizeof(si.StartupInfo))
	if mitigation != 0 {
		var size uintptr
		pInitAttr.Call(0, 1, 0, uintptr(unsafe.Pointer(&size)))
		buf := make([]byte, size)
		if r, _, err := pInitAttr.Call(uintptr(unsafe.Pointer(&buf[0])), 1, 0, uintptr(unsafe.Pointer(&size))); r == 0 {
			fmt.Println("InitializeProcThreadAttributeList", err)
			os.Exit(1)
		}
		if r, _, err := pUpdAttr.Call(uintptr(unsafe.Pointer(&buf[0])), 0, 0x20007, uintptr(unsafe.Pointer(&mitigation)), 8, 0, 0); r == 0 {
			fmt.Println("UpdateProcThreadAttribute", err)
			os.Exit(1)
		}
		si.attrs = uintptr(unsafe.Pointer(&buf[0]))
		si.Cb = uint32(unsafe.Sizeof(si))
		flags |= 0x80000 // EXTENDED_STARTUPINFO_PRESENT
	}
	var pi syscall.ProcessInformation
	if err := syscall.CreateProcess(nil, cl, nil, nil, false, flags, nil, nil, &si.StartupInfo, &pi); err != nil {
		fmt.Println("   CreateProcess:", err)
	}
	return pi
}

// layout returns the PEB, the main TEB and the allocation bases below
// 0x7000_0000_0000 other than KUSER_SHARED_DATA's.
func layout(pi syscall.ProcessInformation) string {
	pbi := make([]byte, 48)
	pNtQIP.Call(uintptr(pi.Process), 0, uintptr(unsafe.Pointer(&pbi[0])), 48, 0)
	tbi := make([]byte, 48)
	pNtQIT.Call(uintptr(pi.Thread), 0, uintptr(unsafe.Pointer(&tbi[0])), 48, 0)
	s := fmt.Sprintf("peb %#x teb %#x allocations", binary.LittleEndian.Uint64(pbi[8:]), binary.LittleEndian.Uint64(tbi[8:]))
	last := uintptr(0)
	for a := uintptr(0x10000); a < 0x7000_0000_0000; {
		var m mbi
		if r, _, _ := pVQ.Call(uintptr(pi.Process), a, uintptr(unsafe.Pointer(&m)), unsafe.Sizeof(m)); r == 0 {
			break
		}
		if m.State != 0x10000 && m.AllocBase != last && m.AllocBase != 0x7ffe0000 {
			last = m.AllocBase
			s += fmt.Sprintf(" %#x", m.AllocBase)
		}
		a = m.Base + m.Size
	}
	return s
}

func main() {
	runtime.LockOSThread() // the debugger is the thread that created the process
	dir, _ := os.MkdirTemp("", "s10")
	const debugFlags = 0x4 | 0x2 | 0x08000000 // as winstub: suspended, debugged, no window
	const bottomUp, highEntropy = 1 << 16, 1 << 20
	if len(os.Args) > 1 {
		os.WriteFile(filepath.Join(dir, "stub0.exe"), stubPE(0x8100, 0x23, 0x7100_0000_0000, 0x2000), 0o755)
		ntVariants(filepath.Join(dir, "stub0.exe"))
		return
	}
	for i, v := range []struct {
		name       string
		chars      uint16 // DllCharacteristics
		fileChars  uint16
		base       uint64
		size       uint32
		mitigation uint64
	}{
		{"stub as winstub builds it (relocs stripped, no ASLR)", 0x8100, 0x23, 0x7100_0000_0000, 0x2000, 0},
		{"relocatable stub, DYNAMIC_BASE|HIGH_ENTROPY_VA", 0x8160, 0x22, 0x7100_0000_0000, 0x2000, 0},
		{"relocatable stub plus bottom-up and high-entropy ASLR policy", 0x8160, 0x22, 0x7100_0000_0000, 0x2000, bottomUp | highEntropy},
		{"winstub's stub plus bottom-up and high-entropy ASLR policy", 0x8100, 0x23, 0x7100_0000_0000, 0x2000, bottomUp | highEntropy},
		{"stub image at 0x200000, 2 MiB", 0x8100, 0x23, 0x200000, 0x200000, 0},
		{"stub image at 0x10000 up to 0x7FFE0000", 0x8100, 0x23, 0x10000, 0x7FFC_0000, 0},
	} {
		exe := filepath.Join(dir, fmt.Sprintf("stub%d.exe", i))
		os.WriteFile(exe, stubPE(v.chars, v.fileChars, v.base, v.size), 0o755)
		fmt.Println("process:", v.name)
		for n := 0; n < 10; n++ {
			pi := startFlags(exe, debugFlags, v.mitigation)
			if pi.Process == 0 {
				break
			}
			fmt.Println("  ", layout(pi))
			if n == 0 {
				fmt.Println("   resumed:", idleAtEntry(pi, true))
			} else {
				syscall.TerminateProcess(pi.Process, 0)
				pump(200 * time.Millisecond)
			}
		}
	}
	ntVariants(filepath.Join(dir, "stub0.exe"))
}

// pump continues the debug events of a debugged process for d (a debugged
// process stops at each one). Exceptions other than the loader's breakpoint are
// passed on; the first-chance code is printed.
func pump(d time.Duration) {
	end := time.Now().Add(d)
	ev := make([]byte, 176)
	for time.Now().Before(end) {
		if r, _, _ := pWaitDbg.Call(uintptr(unsafe.Pointer(&ev[0])), 100); r == 0 {
			continue
		}
		code := binary.LittleEndian.Uint32(ev[0:])
		pid, tid := binary.LittleEndian.Uint32(ev[4:]), binary.LittleEndian.Uint32(ev[8:])
		cont := uintptr(0x00010002) // DBG_CONTINUE
		if code == 1 {              // EXCEPTION_DEBUG_EVENT
			exc := binary.LittleEndian.Uint32(ev[16:])
			if exc != 0x80000003 {
				fmt.Printf("  exception %#x at %#x\n", exc, binary.LittleEndian.Uint64(ev[32:]))
				cont = 0x80010001 // DBG_EXCEPTION_NOT_HANDLED
			}
		}
		pContDbg.Call(uintptr(pid), uintptr(tid), cont)
	}
}
