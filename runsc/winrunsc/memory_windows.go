// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package winrunsc

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// hostPhysicalMemory returns the host's physical memory in bytes, or 0 if
// Windows does not say. It is the sandbox's MemTotal (/proc/meminfo, sysinfo),
// as runsc on Linux reports the host's MemTotal for a sandbox without a memory
// limit (ADR 0062); without it the Sentry showed its 2 GB floor.
func hostPhysicalMemory() uint64 {
	var m struct {
		length, load                         uint32
		totalPhys, availPhys, totalPageFile  uint64
		availPageFile, totalVirtual, availVA uint64
		availExtendedVirtual                 uint64
	}
	m.length = uint32(unsafe.Sizeof(m))
	if r, _, _ := windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalMemoryStatusEx").Call(uintptr(unsafe.Pointer(&m))); r == 0 {
		return 0
	}
	return m.totalPhys
}
