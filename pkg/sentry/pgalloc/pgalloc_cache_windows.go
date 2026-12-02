// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package pgalloc

import (
	"os"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

// fileCacheMax is the bound of the file page cache (gvisor-windows ADR 0038):
// RUNSC_FILE_CACHE_MAX in bytes, 0 for no bound, by default a quarter of the
// host's physical memory. Past it, evictable cache pages are evicted
// (SetPageCacheMax).
func fileCacheMax() uint64 {
	if v, ok := os.LookupEnv("RUNSC_FILE_CACHE_MAX"); ok {
		if n, err := strconv.ParseUint(v, 10, 64); err == nil {
			return n
		}
	}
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
	return m.totalPhys / 4
}
