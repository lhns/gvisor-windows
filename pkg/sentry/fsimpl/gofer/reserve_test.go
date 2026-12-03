// gvisor-windows: tests of the space reserve logic, see docs/adr/0044.

package gofer

import (
	"errors"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
)

const (
	mib = 1 << 20
	gib = 1 << 30
)

type reserveEnv struct {
	r       *spaceReserve
	avail   uint64
	calls   int
	err     error
	clock   time.Time
	user    context.Context // no CAP_SYS_RESOURCE
	engine  context.Context // CAP_SYS_RESOURCE
	nonRoot context.Context // uid 1000 without capabilities
}

func newReserveEnv(t *testing.T, reserve, avail uint64) *reserveEnv {
	t.Helper()
	e := &reserveEnv{avail: avail, clock: time.Unix(1000, 0)}
	e.r = &spaceReserve{
		reserve: reserve,
		statfs: func(context.Context) (uint64, error) {
			e.calls++
			return e.avail, e.err
		},
		now: func() time.Time { return e.clock },
	}
	ns := auth.NewRootUserNamespace()
	root := auth.NewRootCredentials(ns)
	noCap := auth.NewRootCredentials(ns)
	noCap.EffectiveCaps.Clear(linux.CAP_SYS_RESOURCE)
	e.engine = auth.ContextWithCredentials(context.Background(), root)
	e.user = auth.ContextWithCredentials(context.Background(), noCap)
	e.nonRoot = auth.ContextWithCredentials(context.Background(), auth.NewUserCredentials(1000, 1000, nil, nil, ns))
	return e
}

func TestVFSReserveDisabled(t *testing.T) {
	e := newReserveEnv(t, 0, 0)
	n, err := e.r.allow(e.user, 123)
	if n != 123 || err != nil || e.calls != 0 {
		t.Errorf("allow = %d, %v, %d statfs calls; want 123, nil, 0", n, err, e.calls)
	}
}

func TestVFSReservePartialAndENOSPC(t *testing.T) {
	e := newReserveEnv(t, 100*mib, 10*gib)
	for _, ctx := range []context.Context{e.user, e.nonRoot} {
		if n, err := e.r.allow(ctx, 5*mib); n != 5*mib || err != nil {
			t.Errorf("allow(5 MiB) = %d, %v; want all", n, err)
		}
	}
	// Close to the reserve: cut to the bytes above it.
	e.avail = 100*mib + 3*mib
	e.clock = e.clock.Add(time.Second)
	if n, err := e.r.allow(e.user, 10*mib); n != 3*mib || err != nil {
		t.Errorf("allow(10 MiB) = %d, %v; want 3 MiB", n, err)
	}
	// At the reserve: nothing, and creates fail.
	e.avail = 100 * mib
	e.clock = e.clock.Add(time.Second)
	if _, err := e.r.allow(e.user, 1); !linuxerr.Equals(linuxerr.ENOSPC, err) {
		t.Errorf("allow at reserve: err = %v, want ENOSPC", err)
	}
	if _, err := e.r.allow(e.user, 0); !linuxerr.Equals(linuxerr.ENOSPC, err) {
		t.Errorf("create at reserve: err = %v, want ENOSPC", err)
	}
	// Below the reserve.
	e.avail = 10 * mib
	if _, err := e.r.allow(e.user, 1); !linuxerr.Equals(linuxerr.ENOSPC, err) {
		t.Errorf("allow below reserve: err = %v, want ENOSPC", err)
	}
	// One byte above: a create is fine, a write gets one byte.
	e.avail = 100*mib + 1
	if n, err := e.r.allow(e.user, 0); n != 0 || err != nil {
		t.Errorf("create above reserve = %d, %v; want ok", n, err)
	}
	if n, err := e.r.allow(e.user, 50); n != 1 || err != nil {
		t.Errorf("allow(50) = %d, %v; want 1", n, err)
	}
}

func TestVFSReserveRefreshRules(t *testing.T) {
	e := newReserveEnv(t, 100*mib, 10*gib)
	e.r.allow(e.user, 1)
	if e.calls != 1 {
		t.Fatalf("first call: %d statfs calls, want 1", e.calls)
	}
	// Far from the reserve and young: no new query.
	e.clock = e.clock.Add(90 * time.Millisecond)
	e.r.allow(e.user, 1)
	if e.calls != 1 {
		t.Errorf("at 90 ms: %d statfs calls, want 1", e.calls)
	}
	// Older than 100 ms: query again.
	e.clock = e.clock.Add(20 * time.Millisecond)
	e.r.allow(e.user, 1)
	if e.calls != 2 {
		t.Errorf("at 110 ms: %d statfs calls, want 2", e.calls)
	}
	// Within 256 MiB above the reserve: every call asks.
	e.avail = 100*mib + 200*mib
	e.clock = e.clock.Add(time.Second)
	e.r.allow(e.user, 1)
	before := e.calls
	e.r.allow(e.user, 1)
	e.r.allow(e.user, 1)
	if e.calls != before+2 {
		t.Errorf("near zone: %d new statfs calls, want 2", e.calls-before)
	}
}

func TestVFSReserveAdmittedLowersEstimate(t *testing.T) {
	e := newReserveEnv(t, 100*mib, 100*mib+2*gib)
	e.r.allow(e.user, 1)
	calls := e.calls
	// 2 GiB above the reserve, 1724 MiB admitted: 324 MiB left above it,
	// from the young answer and without asking statfs (outside the near zone).
	e.r.admit(1*gib + 700*mib)
	e.clock = e.clock.Add(10 * time.Millisecond)
	if n, err := e.r.allow(e.user, 1*gib); err != nil || n != 324*mib {
		t.Errorf("allow after admit = %d, %v; want 324 MiB", n, err)
	}
	if e.calls != calls {
		t.Errorf("statfs asked again for a young answer outside the near zone")
	}
	// Admitting more brings the estimate into the near zone: statfs is
	// asked, and its answer replaces the estimate.
	e.r.admit(200 * mib)
	e.avail = 50 * mib
	if _, err := e.r.allow(e.user, 1); !linuxerr.Equals(linuxerr.ENOSPC, err) {
		t.Errorf("after refresh below reserve: err = %v, want ENOSPC", err)
	}
	if e.calls != calls+1 {
		t.Errorf("near zone did not ask statfs: %d calls, want %d", e.calls, calls+1)
	}
}

func TestVFSReserveCapabilityBypass(t *testing.T) {
	e := newReserveEnv(t, 100*mib, 0)
	if n, err := e.r.allow(e.engine, 5*mib); n != 5*mib || err != nil {
		t.Errorf("engine allow on a full volume = %d, %v; want all", n, err)
	}
	if n, err := e.r.allow(e.engine, 0); n != 0 || err != nil {
		t.Errorf("engine create on a full volume: %v", err)
	}
	if _, err := e.r.allow(e.user, 1); !linuxerr.Equals(linuxerr.ENOSPC, err) {
		t.Errorf("root without CAP_SYS_RESOURCE: err = %v, want ENOSPC", err)
	}
	if _, err := e.r.allow(e.nonRoot, 1); !linuxerr.Equals(linuxerr.ENOSPC, err) {
		t.Errorf("uid 1000: err = %v, want ENOSPC", err)
	}
}

func TestVFSReserveStatfsErrorAllows(t *testing.T) {
	e := newReserveEnv(t, 100*mib, 0)
	e.err = errors.New("boom")
	for i := 0; i < 3; i++ {
		if n, err := e.r.allow(e.user, 7); n != 7 || err != nil {
			t.Errorf("allow with failing statfs = %d, %v; want 7, nil", n, err)
		}
	}
	if !e.r.warned {
		t.Errorf("failure not recorded as warned")
	}
	// Recovers when statfs works again.
	e.err = nil
	if _, err := e.r.allow(e.user, 1); !linuxerr.Equals(linuxerr.ENOSPC, err) {
		t.Errorf("after recovery: err = %v, want ENOSPC", err)
	}
}
