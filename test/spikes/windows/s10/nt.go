package main

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

// Process creation through NtCreateUserProcess with PsAttributeMemoryReserve
// (undocumented; layout from phnt's ntpsapi.h): the kernel reserves the given
// ranges in the new process before it places the PEB and the first TEB.

var (
	pNtCreateUserProcess = ntdll.NewProc("NtCreateUserProcess")
	pRtlCreateParams     = ntdll.NewProc("RtlCreateProcessParametersEx")
	pRtlInitUnicode      = ntdll.NewProc("RtlInitUnicodeString")
)

type unicodeString struct {
	Length, MaximumLength uint16
	_                     uint32
	Buffer                *uint16
}

type psAttribute struct {
	Attribute uintptr
	Size      uintptr
	Value     uintptr
	RetLen    uintptr
}

type memReserve struct{ Addr, Size uintptr }

const (
	psAttrImageName     = 5 | 0x20000
	psAttrMemoryReserve = 7 | 0x20000
)

func ustr(s string) *unicodeString {
	u := new(unicodeString)
	p, _ := syscall.UTF16PtrFromString(s)
	pRtlInitUnicode.Call(uintptr(unsafe.Pointer(u)), uintptr(unsafe.Pointer(p)))
	return u
}

// ntStart creates exe suspended with the ranges in res reserved.
func ntStart(exe string, res []memReserve) (syscall.ProcessInformation, error) {
	var pi syscall.ProcessInformation
	img := ustr(exe)
	cmd := ustr(`"` + exe + `"`)
	var params uintptr
	if r, _, _ := pRtlCreateParams.Call(uintptr(unsafe.Pointer(&params)), uintptr(unsafe.Pointer(img)), 0, 0, uintptr(unsafe.Pointer(cmd)), 0, 0, 0, 0, 0, 1); r != 0 {
		return pi, fmt.Errorf("RtlCreateProcessParametersEx: %#x", r)
	}
	ntImg := ustr(`\??\` + exe)
	createInfo := make([]uintptr, 11) // PS_CREATE_INFO, 88 bytes
	createInfo[0] = 88
	type attrList struct {
		Total uintptr
		A     [2]psAttribute
	}
	al := attrList{}
	al.A[0] = psAttribute{Attribute: psAttrImageName, Size: uintptr(ntImg.Length), Value: uintptr(unsafe.Pointer(ntImg.Buffer))}
	n := 1
	if len(res) > 0 {
		al.A[1] = psAttribute{Attribute: psAttrMemoryReserve, Size: uintptr(len(res)) * unsafe.Sizeof(res[0]), Value: uintptr(unsafe.Pointer(&res[0]))}
		n = 2
	}
	al.Total = unsafe.Sizeof(al.Total) + uintptr(n)*unsafe.Sizeof(al.A[0])
	var hp, ht syscall.Handle
	r, _, _ := pNtCreateUserProcess.Call(uintptr(unsafe.Pointer(&hp)), uintptr(unsafe.Pointer(&ht)), 0x1FFFFF, 0x1FFFFF, 0, 0, 0, 1, params,
		uintptr(unsafe.Pointer(&createInfo[0])), uintptr(unsafe.Pointer(&al)))
	runtime.KeepAlive(ntImg)
	runtime.KeepAlive(res)
	if r != 0 {
		return pi, fmt.Errorf("NtCreateUserProcess: %#x", r)
	}
	pi.Process, pi.Thread = hp, ht
	return pi, nil
}

// ntVariants starts the stub through NtCreateUserProcess with several
// reservations and reports the layout, whether a reservation can be released,
// and whether the process reaches its entry point.
func ntVariants(exe string) {
	for _, v := range []struct {
		name string
		res  []memReserve
	}{
		{"no reservation", nil},
		{"[0x200000,0x400000)", []memReserve{{0x200000, 0x200000}}},
		{"[0x200000,0x7FFE0000) and [0x80000000,0x7000_0000_0000)", []memReserve{{0x200000, 0x7FFE0000 - 0x200000}, {0x80000000, 0x7000_0000_0000 - 0x80000000}}},
		{"[0x200000,0x7FFE0000)", []memReserve{{0x200000, 0x7FFE0000 - 0x200000}}},
		{"[0x80000000,0x7000_0000_0000)", []memReserve{{0x80000000, 0x7000_0000_0000 - 0x80000000}}},
	} {
		fmt.Println("process: NtCreateUserProcess, reserve", v.name)
		for n := 0; n < 5; n++ {
			pi, err := ntStart(exe, v.res)
			if err != nil {
				fmt.Println("  ", err)
				break
			}
			fmt.Println("  ", layout(pi))
			if n == 0 && len(v.res) > 0 {
				var m mbi
				pVQ.Call(uintptr(pi.Process), v.res[0].Addr, uintptr(unsafe.Pointer(&m)), unsafe.Sizeof(m))
				fmt.Printf("   at %#x: state %#x type %#x allocbase %#x size %#x\n", v.res[0].Addr, m.State, m.Type, m.AllocBase, m.Size)
				for _, r := range v.res {
					ok, _, err := pVF.Call(uintptr(pi.Process), r.Addr, 0, 0x8000)
					fmt.Printf("   VirtualFreeEx(%#x) = %d %v\n", r.Addr, ok, err)
				}
				fmt.Println("  ", layout(pi))
			}
			if n == 0 {
				fmt.Println("   resumed:", idleAtEntry(pi, false))
			} else {
				syscall.TerminateProcess(pi.Process, 0)
			}
		}
	}
}
