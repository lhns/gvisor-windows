// gvisor-windows: space reserve for the engine, see docs/adr/0044.

package gofer

import (
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sync"
)

const (
	// reserveMaxAge is how long a statfs answer is trusted.
	reserveMaxAge = 100 * time.Millisecond
	// reserveNearZone: closer than this above the reserve, every checked
	// call asks statfs again.
	reserveNearZone = 256 << 20
)

// spaceReserve keeps the last bytes of a volume for writers with
// CAP_SYS_RESOURCE, as ext4's reserved blocks do.
type spaceReserve struct {
	reserve uint64
	// statfs returns the bytes available to unprivileged writers.
	statfs func(ctx context.Context) (uint64, error)
	now    func() time.Time

	mu       sync.Mutex
	valid    bool
	last     uint64    // available bytes at lastTime
	lastTime time.Time // time of the last statfs
	admitted uint64    // bytes admitted since lastTime
	warned   bool
}

// estimateLocked returns the available bytes, asking statfs again when the
// last answer is old or close to the reserve. ok is false if statfs failed.
func (r *spaceReserve) estimateLocked(ctx context.Context) (uint64, bool) {
	now := r.now()
	est := uint64(0)
	if r.valid && r.last > r.admitted {
		est = r.last - r.admitted
	}
	if !r.valid || now.Sub(r.lastTime) > reserveMaxAge || est < r.reserve+reserveNearZone {
		avail, err := r.statfs(ctx)
		if err != nil {
			if !r.warned {
				r.warned = true
				ctx.Warningf("gofer: cannot read the free space for the reserve, not enforcing it: %v", err)
			}
			return 0, false
		}
		r.valid, r.last, r.lastTime, r.admitted = true, avail, now, 0
		est = avail
	}
	return est, true
}

// allow returns how many of the n bytes of growth the writer of ctx may use,
// or ENOSPC if none. n == 0 asks whether a file may be created.
func (r *spaceReserve) allow(ctx context.Context, n uint64) (uint64, error) {
	if r.reserve == 0 {
		return n, nil
	}
	creds := auth.CredentialsFromContext(ctx)
	if creds.HasCapabilityIn(linux.CAP_SYS_RESOURCE, creds.UserNamespace.Root()) {
		return n, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	est, ok := r.estimateLocked(ctx)
	if !ok {
		return n, nil
	}
	if est <= r.reserve {
		return 0, linuxerr.ENOSPC
	}
	if n == 0 {
		return 0, nil
	}
	return min(n, est-r.reserve), nil
}

// admit counts bytes a file grew by.
func (r *spaceReserve) admit(n uint64) {
	if r.reserve == 0 || n == 0 {
		return
	}
	r.mu.Lock()
	r.admitted += n
	r.mu.Unlock()
}

// reserveInit sets up fs.space on first use (it is not saved).
func (fs *filesystem) reserveInit() {
	fs.spaceOnce.Do(func() {
		fs.space = spaceReserve{
			reserve: fs.opts.reserve,
			now:     time.Now,
			statfs: func(ctx context.Context) (uint64, error) {
				st, err := fs.root.inode.statfs(ctx)
				if err != nil {
					return 0, err
				}
				return st.BlocksAvailable * uint64(st.BlockSize), nil
			},
		}
	})
}

// reserveAllow is spaceReserve.allow for fs; free when no reserve is set.
func (fs *filesystem) reserveAllow(ctx context.Context, n uint64) (uint64, error) {
	if fs.opts.reserve == 0 {
		return n, nil
	}
	fs.reserveInit()
	return fs.space.allow(ctx, n)
}

// reserveAdmit counts bytes a file of fs grew by.
func (fs *filesystem) reserveAdmit(n uint64) {
	if fs.opts.reserve == 0 {
		return
	}
	fs.reserveInit()
	fs.space.admit(n)
}
