// Copyright 2026 The gvisor-windows authors.
// Licensed under the Apache License, Version 2.0.

//go:build !windows

package hostcommit

// Start does nothing: only the Windows host has a commit limit to watch.
func Start() {}

// LimitGrowing returns false: there is no monitor.
func LimitGrowing() bool { return false }

func fillStats(*Snapshot) {}
