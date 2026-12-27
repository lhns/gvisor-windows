// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build windows

package boot

import (
	"testing"

	"gvisor.dev/gvisor/pkg/sentry/kernel"
)

// TestGuestRootExiting: DialUnix during shutdown, when init's FSContext has no
// root any more (or init has none), fails with an error instead of walking a path
// from the empty root (a nil dereference that killed runsc after SIGTERM).
func TestGuestRootExiting(t *testing.T) {
	if _, err := guestRoot(nil); err == nil {
		t.Error("guestRoot(nil): no error")
	}
	if _, err := guestRoot(&kernel.FSContext{}); err == nil {
		t.Error("guestRoot of an FSContext without a root: no error")
	}
}
