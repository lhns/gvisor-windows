// S10: what Windows maps at [0x200000,0x400000) in a new process, and whether
// the process still runs when that range is released before it starts
// (non-PIE executables linked by lld load at 0x200000).
package main

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

var (
	k32       = syscall.NewLazyDLL("kernel32.dll")
	pVQ       = k32.NewProc("VirtualQueryEx")
	pVF       = k32.NewProc("VirtualFreeEx")
	pVA       = k32.NewProc("VirtualAllocEx")
	pMapped   = k32.NewProc("K32GetMappedFileNameW")
	ntdll     = syscall.NewLazyDLL("ntdll.dll")
	pUnmap    = ntdll.NewProc("NtUnmapViewOfSection")
	pResume   = k32.NewProc("ResumeThread")
	pExitCode = k32.NewProc("GetExitCodeProcess")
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

func start(cmd string) syscall.ProcessInformation {
	cl, _ := syscall.UTF16PtrFromString(cmd)
	var si syscall.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi syscall.ProcessInformation
	if err := syscall.CreateProcess(nil, cl, nil, nil, false, 0x4, nil, nil, &si, &pi); err != nil {
		fmt.Println("CreateProcess", cmd, err)
		os.Exit(1)
	}
	return pi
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

func main() {
	exe, _ := os.Executable()
	if len(os.Args) > 1 && os.Args[1] == "child" {
		os.Exit(7)
	}
	for _, cmd := range []string{`"` + exe + `" child`, `C:\Windows\System32\cmd.exe /c exit 7`} {
		fmt.Println("process:", cmd)
		pi := start(cmd)
		dump(pi.Process, 0x10000, 0x80000000)
		// Release whatever covers [0x200000,0x400000), then run the process.
		var m mbi
		pVQ.Call(uintptr(pi.Process), 0x200000, uintptr(unsafe.Pointer(&m)), unsafe.Sizeof(m))
		var r uintptr
		var err error
		switch m.Type {
		case 0x40000: // MEM_MAPPED
			r, _, err = pUnmap.Call(uintptr(pi.Process), m.AllocBase)
			fmt.Printf("  NtUnmapViewOfSection(%#x) = %#x\n", m.AllocBase, r)
		case 0x20000: // MEM_PRIVATE
			r, _, err = pVF.Call(uintptr(pi.Process), m.AllocBase, 0, 0x8000)
			fmt.Printf("  VirtualFreeEx(%#x) = %d %v\n", m.AllocBase, r, err)
		default:
			fmt.Printf("  type %#x left alone\n", m.Type)
		}
		r, _, err = pVA.Call(uintptr(pi.Process), 0x200000, 0x200000, 0x3000, 0x04)
		fmt.Printf("  VirtualAllocEx(0x200000, 2 MiB) after release = %#x %v\n", r, err)
		dump(pi.Process, 0x100000, 0x500000)
		pResume.Call(uintptr(pi.Thread))
		syscall.WaitForSingleObject(pi.Process, 20000)
		var code uint32
		pExitCode.Call(uintptr(pi.Process), uintptr(unsafe.Pointer(&code)))
		fmt.Printf("  exit code after release: %d (7 = ran normally)\n", code)
		// And once without touching it, for comparison.
		pi = start(cmd)
		pResume.Call(uintptr(pi.Thread))
		syscall.WaitForSingleObject(pi.Process, 20000)
		pExitCode.Call(uintptr(pi.Process), uintptr(unsafe.Pointer(&code)))
		fmt.Printf("  exit code untouched: %d\n", code)
	}
}
