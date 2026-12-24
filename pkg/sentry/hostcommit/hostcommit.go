// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

// Package hostcommit is the host commit floor (gvisor-windows ADR 0074): below
// it, guests are refused new processes and new memory before runsc's own heap
// runs out of host commit.
package hostcommit

import "sync/atomic"

// TestBelowAfter, when above 0 (test harnesses only: sentryguest -floor-after;
// never set from the environment or by a guest), puts the floor as crossed once
// that many new processes were let through (ADR 0074's forced test).
var TestBelowAfter atomic.Int64
