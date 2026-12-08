// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package boot

import "testing"

// TestHostFolderOptionsHostAtime: host-atime is a host-folder option and sets
// HostAtime; without it the default stays pass-through.
func TestHostFolderOptionsHostAtime(t *testing.T) {
	if !isHostFolderOption("host-atime") {
		t.Error("host-atime is not a host-folder option")
	}
	if hf := hostFolderOptions(`C:\x`, []string{"host-atime", "park-handles=off"}); !hf.HostAtime || !hf.NoParkHandles {
		t.Errorf("host-atime park-handles=off: %+v", hf)
	}
	if hf := hostFolderOptions(`C:\x`, nil); hf.HostAtime {
		t.Error("HostAtime on by default")
	}
}
