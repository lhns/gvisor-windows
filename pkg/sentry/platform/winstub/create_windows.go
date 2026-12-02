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
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
)

// Creating the stub process with the guest range reserved (ADR 0035).
//
// CreateProcess lets the kernel put the stub's PEB and first TEB in a 2 MiB
// reservation at the lowest free 2 MiB-aligned address, 0x200000, where non-PIE
// executables linked by lld load. NtCreateUserProcess with
// PsAttributeMemoryReserve reserves [0x200000,0x7FFE0000) and
// [0x80000000,ReserveMax) first, so the PEB and TEB land at ReserveMax, above the
// guest range; the reservations are released before the placeholders are made.
// It is the default and gives the guest [0x1F0000,0x400000) as well
// (stubasm.LowGuest); WINSTUB_RESERVE_CREATE=0 goes back to CreateProcess and a
// guest range from 0x400000. The layout of the native
// structures follows phnt (ntpsapi.h, ntrtl.h).

// reserveCreate is cleared by WINSTUB_RESERVE_CREATE=0.
var reserveCreate = os.Getenv("WINSTUB_RESERVE_CREATE") != "0"

func init() {
	if reserveCreate {
		stubasm.LowGuest()
	}
}

var (
	pNtCreateUserProcess   = ntd.NewProc("NtCreateUserProcess")
	pRtlCreateProcParamsEx = ntd.NewProc("RtlCreateProcessParametersEx")
	pRtlDestroyProcParams  = ntd.NewProc("RtlDestroyProcessParameters")
	pRtlInitUnicodeString  = ntd.NewProc("RtlInitUnicodeString")
	pDbgUiConnectToDbg     = ntd.NewProc("DbgUiConnectToDbg")
	pDbgUiGetThreadDebug   = ntd.NewProc("DbgUiGetThreadDebugObject")
	pGetProcessID          = k32.NewProc("GetProcessId")
	pGetThreadID           = k32.NewProc("GetThreadId")
)

type unicodeString struct {
	length, maxLength uint16
	_                 uint32
	buffer            *uint16
}

func newUnicodeString(s string) (*unicodeString, error) {
	p, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		return nil, err
	}
	u := new(unicodeString)
	pRtlInitUnicodeString.Call(uintptr(unsafe.Pointer(u)), uintptr(unsafe.Pointer(p)))
	return u, nil
}

type psAttribute struct {
	attribute, size, value, retLen uintptr
}

type psMemoryReserve struct{ addr, size uintptr }

const (
	psAttrDebugObject   = 1 | 0x20000 | 0x40000 // PsAttributeDebugObject, input, additive
	psAttrImageName     = 5 | 0x20000           // PsAttributeImageName, input
	psAttrMemoryReserve = 7 | 0x20000           // PsAttributeMemoryReserve, input

	processCreateNoDebugInherit = 0x2 // DEBUG_ONLY_THIS_PROCESS
	threadCreateSuspended       = 0x1
	processAllAccess            = 0x1FFFFF
	threadAllAccess             = 0x1FFFFF

	psCreateInfoSize = 88
	psCreateSuccess  = 6
)

// stubReserve is what the kernel reserves before it places the PEB and TEB:
// everything the guest may use above the stub's low area, except the 2 MiB that
// hold KUSER_SHARED_DATA (a reservation over it fails with
// STATUS_CONFLICTING_ADDRESSES).
var stubReserve = [2]psMemoryReserve{
	{0x200000, 0x7FFE_0000 - 0x200000},
	{0x8000_0000, uintptr(stubasm.ReserveMax) - 0x8000_0000},
}

// stubProc is the created stub: handles of the process and its main thread.
type stubProc struct {
	Process, Thread     uintptr
	ProcessId, ThreadId uint32
}

// createStub creates a stub process, suspended and debugged by the calling
// thread. It is the one place stubs are created: the sandbox work (branch
// security-boundary) puts its token, job, mitigation and child-process policy
// here too; for the reserved path they become PS attributes (PsAttributeToken
// 2, PsAttributeMitigationOptions 16, PsAttributeJobList 19,
// PsAttributeChildProcessPolicy 20) passed as extra.
//
// Preconditions: the calling thread is locked to its OS thread and is the
// debugger of the stub (the debug loop).
func (p *Platform) createStub() (stubProc, error) {
	if reserveCreate {
		return createStubReserved(p.stubPath, nil)
	}
	cl, _ := syscall.UTF16PtrFromString(`"` + p.stubPath + `"`)
	var si syscall.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi syscall.ProcessInformation
	const createSuspended, debugOnlyThis, noWindow = 0x4, 0x2, 0x08000000
	if err := syscall.CreateProcess(nil, cl, nil, nil, false, createSuspended|debugOnlyThis|noWindow, nil, nil, &si, &pi); err != nil {
		return stubProc{}, fmt.Errorf("CreateProcess: %w", err)
	}
	return stubProc{uintptr(pi.Process), uintptr(pi.Thread), pi.ProcessId, pi.ThreadId}, nil
}

// createStubReserved creates the stub as createStub does (as CreateProcess with
// DEBUG_ONLY_THIS_PROCESS would), with stubReserve reserved and then released
// again, and the attributes in extra added.
func createStubReserved(path string, extra []psAttribute) (stubProc, error) {
	var pi stubProc
	if r, _, _ := pDbgUiConnectToDbg.Call(); r != 0 {
		return pi, fmt.Errorf("DbgUiConnectToDbg: %#x", r)
	}
	dbg, _, _ := pDbgUiGetThreadDebug.Call()
	if dbg == 0 {
		return pi, fmt.Errorf("DbgUiGetThreadDebugObject: no debug object")
	}
	img, err := newUnicodeString(path)
	if err != nil {
		return pi, err
	}
	cmd, err := newUnicodeString(`"` + path + `"`)
	if err != nil {
		return pi, err
	}
	ntImg, err := newUnicodeString(`\??\` + path)
	if err != nil {
		return pi, err
	}
	var params uintptr
	const normalized = 1 // RTL_USER_PROC_PARAMS_NORMALIZED
	if r, _, _ := pRtlCreateProcParamsEx.Call(uintptr(unsafe.Pointer(&params)), uintptr(unsafe.Pointer(img)), 0, 0, uintptr(unsafe.Pointer(cmd)), 0, 0, 0, 0, 0, normalized); r != 0 {
		return pi, fmt.Errorf("RtlCreateProcessParametersEx: %#x", r)
	}
	defer pRtlDestroyProcParams.Call(params)
	var createInfo [psCreateInfoSize / 8]uint64
	createInfo[0] = psCreateInfoSize
	a := append([]psAttribute{
		{attribute: psAttrImageName, size: uintptr(ntImg.length), value: uintptr(unsafe.Pointer(ntImg.buffer))},
		{attribute: psAttrDebugObject, size: unsafe.Sizeof(dbg), value: dbg},
		{attribute: psAttrMemoryReserve, size: unsafe.Sizeof(stubReserve), value: uintptr(unsafe.Pointer(&stubReserve[0]))},
	}, extra...)
	// PS_ATTRIBUTE_LIST: its total length in bytes, then the attributes.
	attrs := make([]uintptr, 1+4*len(a))
	attrs[0] = uintptr(len(attrs)) * unsafe.Sizeof(uintptr(0))
	for i, x := range a {
		copy(attrs[1+4*i:], []uintptr{x.attribute, x.size, x.value, x.retLen})
	}
	var hp, ht uintptr
	r, _, _ := pNtCreateUserProcess.Call(uintptr(unsafe.Pointer(&hp)), uintptr(unsafe.Pointer(&ht)), processAllAccess, threadAllAccess, 0, 0,
		processCreateNoDebugInherit, threadCreateSuspended, params, uintptr(unsafe.Pointer(&createInfo[0])), uintptr(unsafe.Pointer(&attrs[0])))
	runtime.KeepAlive(img)
	runtime.KeepAlive(cmd)
	runtime.KeepAlive(ntImg)
	runtime.KeepAlive(attrs)
	if r != 0 {
		return pi, fmt.Errorf("NtCreateUserProcess: %#x", r)
	}
	if createInfo[1]&0xFFFFFFFF == psCreateSuccess {
		// SuccessState: the image file and section handles (offsets 24, 32).
		for _, h := range createInfo[3:5] {
			if h != 0 {
				pCloseHandle.Call(uintptr(h))
			}
		}
	}
	for _, res := range stubReserve {
		if ok, _, err := pVirtualFreeEx.Call(hp, res.addr, 0, memRelease); ok == 0 {
			pTerminateProcess.Call(hp, 1)
			pCloseHandle.Call(hp)
			pCloseHandle.Call(ht)
			return pi, fmt.Errorf("releasing the reservation at %#x: %v", res.addr, err)
		}
	}
	pid, _, _ := pGetProcessID.Call(hp)
	tid, _, _ := pGetThreadID.Call(ht)
	return stubProc{hp, ht, uint32(pid), uint32(tid)}, nil
}
