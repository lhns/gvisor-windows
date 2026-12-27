// Copyright 2019 The gVisor Authors.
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

package ext

import (
	"os"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/uniqueid"
)

// testContext is a context.Context with what the VFS and the filesystem need
// (the tree has no shared test context; this is the upstream contexttest
// without the platform).
type testContext struct {
	context.Context
	limits *limits.LimitSet
	mf     *pgalloc.MemoryFile
	creds  *auth.Credentials
}

func newTestContext(tb testing.TB) *testContext {
	tb.Helper()
	memfd, err := memutil.CreateMemFD("ext-test-memory", 0)
	if err != nil {
		tb.Fatalf("creating the application memory file: %v", err)
	}
	memfile := os.NewFile(uintptr(memfd), "ext-test-memory")
	mf, err := pgalloc.NewMemoryFile(memfile, pgalloc.MemoryFileOpts{})
	if err != nil {
		memfile.Close()
		tb.Fatalf("creating the pgalloc.MemoryFile: %v", err)
	}
	return &testContext{
		Context: context.Background(),
		limits:  limits.NewLimitSet(),
		mf:      mf,
		creds:   auth.NewAnonymousCredentials(),
	}
}

var (
	globalUniqueID    atomic.Uint64
	lastInotifyCookie atomic.Uint32
)

type uniqueIDProvider struct{}

func (*uniqueIDProvider) UniqueID() uint64 { return globalUniqueID.Add(1) }

type hostClock struct {
	ktime.WallRateClock
	ktime.NoClockEvents
}

func (*hostClock) Now() ktime.Time { return ktime.FromNanoseconds(time.Now().UnixNano()) }

// Value implements context.Context.
func (t *testContext) Value(key any) any {
	switch key {
	case auth.CtxCredentials:
		return t.creds
	case limits.CtxLimits:
		return t.limits
	case pgalloc.CtxMemoryFile:
		return t.mf
	case uniqueid.CtxGlobalUniqueID:
		return globalUniqueID.Add(1)
	case uniqueid.CtxGlobalUniqueIDProvider:
		return &uniqueIDProvider{}
	case uniqueid.CtxInotifyCookie:
		return lastInotifyCookie.Add(1)
	case ktime.CtxRealtimeClock:
		return &hostClock{}
	}
	return t.Context.Value(key)
}
