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

// Package testonly gates test-only hooks of pkg/ebpf. Being internal, it can be
// imported only by packages under pkg/ebpf, so Sentry code cannot obtain a
// Token and the hooks are unreachable from production callers.
package testonly

// Token is the proof a caller lives under pkg/ebpf (in practice, its tests).
type Token struct{}
