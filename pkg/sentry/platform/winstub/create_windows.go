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
	"runtime"
	"syscall"
	"unsafe"

	"gvisor.dev/gvisor/pkg/sentry/platform/winstub/stubasm"
)

// Creating the stub process with the guest range reserved (ADR 0035).
//
// CreateProcess lets the kernel put the stub's PEB, first TEB and stack in a
// 2 MiB reservation at the lowest free 2 MiB-aligned address, 0x200000, where
// non-PIE executables linked by lld load. NtCreateUserProcess with
// PsAttributeMemoryReserve reserves [0xC0000,0x7FFE0000) first (from the stub area), so that block
// lands at 0x80000000, next to KUSER_SHARED_DATA, inside the hole the guest never
// gets (holeStart, holeEnd); the reservation is released before the placeholders
// are made. Reserving up to ReserveMax instead would push the block out of the
// guest range, but the kernel's cost grows with the reserved size: about 140 ms
// per stub for [0x80000000,ReserveMax), 0.5 ms for the low range alone.
// It is the default and gives the guest [0x1F0000,0x400000) as well
// (stubasm.LowGuest); WINSTUB_RESERVE_CREATE=0 goes back to CreateProcess and a
// guest range from 0x400000. The layout of the native
// structures follows phnt (ntpsapi.h, ntrtl.h).

// reserveCreate is cleared by WINSTUB_RESERVE_CREATE=0.
var reserveCreate = envOn("WINSTUB_RESERVE_CREATE", true)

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
	wcall(pRtlInitUnicodeString, uintptr(unsafe.Pointer(u)), uintptr(unsafe.Pointer(p)))
	return u, nil
}

type psAttribute struct {
	attribute, size, value, retLen uintptr
}

type psMemoryReserve struct{ addr, size uintptr }

const (
	psAttrDebugObject        = 1 | 0x20000 | 0x40000 // PsAttributeDebugObject, input, additive
	psAttrToken              = 2 | 0x20000 | 0x40000 // PsAttributeToken, input, additive (a primary token handle)
	psAttrImageName          = 5 | 0x20000           // PsAttributeImageName, input
	psAttrMemoryReserve      = 7 | 0x20000           // PsAttributeMemoryReserve, input
	psAttrMitigationOptions  = 16 | 0x20000          // PsAttributeMitigationOptions, input (PROCESS_CREATION_MITIGATION_POLICY_*)
	psAttrJobList            = 19 | 0x20000          // PsAttributeJobList, input (HANDLE[])
	psAttrChildProcessPolicy = 20 | 0x20000          // PsAttributeChildProcessPolicy, input (PROCESS_CREATION_CHILD_PROCESS_*)

	processCreateNoDebugInherit = 0x2 // DEBUG_ONLY_THIS_PROCESS
	threadCreateSuspended       = 0x1
	processAllAccess            = 0x1FFFFF
	threadAllAccess             = 0x1FFFFF

	psCreateInfoSize = 88
	psCreateSuccess  = 6
)

// stubReserve is what the kernel reserves before it places the PEB, TEB and
// stack: the stub's low area and the guest range below KUSER_SHARED_DATA (a
// reservation over that fails with STATUS_CONFLICTING_ADDRESSES). From the
// stub area on, not from the guest range: a low-box stub's 256 KiB block that
// otherwise sits at 0x10000 sometimes lands at 0x1C0000 (results 3z).
var stubReserve = [1]psMemoryReserve{
	{uintptr(stubasm.AreaLo), 0x7FFE_0000 - uintptr(stubasm.AreaLo)},
}

// createStubReserved creates the stub suspended and debugged by the calling
// thread (as CreateProcess with DEBUG_ONLY_THIS_PROCESS would), with stubReserve
// reserved and then released again, cwd as its current directory (empty: the
// caller's) and the attributes in extra added: the sandbox's token, mitigations,
// child-process policy and job (sandbox.spawnReserved, ADR 0040).
//
// Preconditions: the calling thread is locked to its OS thread and is the
// debugger of the stub (the debug loop).
func createStubReserved(path, cwd string, extra []psAttribute) (stubProc, error) {
	var pi stubProc
	if r, _, _ := wcall(pDbgUiConnectToDbg, ); r != 0 {
		return pi, fmt.Errorf("DbgUiConnectToDbg: %#x", r)
	}
	dbg, _, _ := wcall(pDbgUiGetThreadDebug, )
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
	var dir *unicodeString
	if cwd != "" {
		if dir, err = newUnicodeString(cwd); err != nil {
			return pi, err
		}
	}
	var params uintptr
	const normalized = 1 // RTL_USER_PROC_PARAMS_NORMALIZED
	if r, _, _ := wcall(pRtlCreateProcParamsEx, uintptr(unsafe.Pointer(&params)), uintptr(unsafe.Pointer(img)), 0, uintptr(unsafe.Pointer(dir)), uintptr(unsafe.Pointer(cmd)), 0, 0, 0, 0, 0, normalized); r != 0 {
		return pi, fmt.Errorf("RtlCreateProcessParametersEx: %#x", r)
	}
	defer wcall(pRtlDestroyProcParams, params)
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
	r, _, _ := wcall(pNtCreateUserProcess, uintptr(unsafe.Pointer(&hp)), uintptr(unsafe.Pointer(&ht)), processAllAccess, threadAllAccess, 0, 0,
		processCreateNoDebugInherit, threadCreateSuspended, params, uintptr(unsafe.Pointer(&createInfo[0])), uintptr(unsafe.Pointer(&attrs[0])))
	runtime.KeepAlive(img)
	runtime.KeepAlive(cmd)
	runtime.KeepAlive(ntImg)
	runtime.KeepAlive(dir)
	runtime.KeepAlive(attrs)
	if r != 0 {
		return pi, fmt.Errorf("NtCreateUserProcess: %#x", r)
	}
	if createInfo[1]&0xFFFFFFFF == psCreateSuccess {
		// SuccessState: the image file and section handles (offsets 24, 32).
		for _, h := range createInfo[3:5] {
			if h != 0 {
				wcall(pCloseHandle, uintptr(h))
			}
		}
	}
	for _, res := range stubReserve {
		if ok, _, err := wcall(pVirtualFreeEx, hp, res.addr, 0, memRelease); ok == 0 {
			wcall(pTerminateProcess, hp, 1)
			wcall(pCloseHandle, hp)
			wcall(pCloseHandle, ht)
			return pi, fmt.Errorf("releasing the reservation at %#x: %v", res.addr, err)
		}
	}
	pid, _, _ := wcall(pGetProcessID, hp)
	tid, _, _ := wcall(pGetThreadID, ht)
	return stubProc{hp, ht, uint32(pid), uint32(tid)}, nil
}
