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

//go:build linux

package binder

import (
	"bytes"
	"errors"
	"os"
	"testing"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/usermem"
)

const testPages = 8

func newTestRange(t *testing.T) (*pageRange, context.Context) {
	t.Helper()
	fd, err := memutil.CreateMemFD("binder-test", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	file := os.NewFile(uintptr(fd), "binder-test")
	mf, err := pgalloc.NewMemoryFile(file, pgalloc.MemoryFileOpts{
		DelayedEviction:         pgalloc.DelayedEvictionDisabled,
		DisableMemoryAccounting: true,
	})
	if err != nil {
		file.Close()
		t.Fatalf("NewMemoryFile: %v", err)
	}
	t.Cleanup(mf.Destroy)
	return newPageRange(mf, 0, testPages), context.Background()
}

func mapRange(t *testing.T, ctx context.Context, p *pageRange, start hostarch.Addr) {
	t.Helper()
	ar := hostarch.AddrRange{Start: start, End: start + hostarch.Addr(p.size())}
	if err := p.AddMapping(ctx, nil, ar, 0, false); err != nil {
		t.Fatal(err)
	}
}

func checkTranslate(t *testing.T, ctx context.Context, p *pageRange, req, opt memmap.MappableRange) ([]memmap.Translation, error) {
	t.Helper()
	ts, err := p.Translate(ctx, req, opt, hostarch.Read)
	if cerr := memmap.CheckTranslateResult(req, opt, hostarch.Read, ts, err); cerr != nil {
		t.Fatalf("Translate(%v, %v): %v", req, opt, cerr)
	}
	return ts, err
}

func TestPageRangeUseRequiresMapping(t *testing.T) {
	p, ctx := newTestRange(t)
	if err := p.useRange(0, 1); !errors.Is(err, linuxerr.ESRCH) {
		t.Fatalf("useRange before mmap: %v, want ESRCH", err)
	}
	mapRange(t, ctx, p, 0x10000)
	if err := p.useRange(0, 1); err != nil {
		t.Fatalf("useRange: %v", err)
	}
	if err := p.useRange(0, testPages+1); !errors.Is(err, linuxerr.EINVAL) {
		t.Fatalf("useRange beyond the mapping: %v, want EINVAL", err)
	}
	// The guest unmaps: allocating fails, the pages stay.
	p.RemoveMapping(ctx, nil, hostarch.AddrRange{Start: 0x10000, End: 0x10000 + hostarch.Addr(p.size())}, 0, false)
	if err := p.useRange(1, 2); !errors.Is(err, linuxerr.ESRCH) {
		t.Fatalf("useRange after munmap: %v, want ESRCH", err)
	}
	if !p.isMapped() {
		t.Fatal("isMapped false after munmap: the mapping is registered for good")
	}
}

func TestPageRangeReadWrite(t *testing.T) {
	p, ctx := newTestRange(t)
	mapRange(t, ctx, p, 0x10000)
	if got := p.userAddr(0x123); got != 0x10123 {
		t.Fatalf("userAddr = %#x, want 0x10123", got)
	}
	if err := p.useRange(1, 4); err != nil {
		t.Fatal(err)
	}
	if err := p.useRange(2, 6); err != nil { // overlaps the allocated pages
		t.Fatal(err)
	}

	// A write across a page boundary reads back; fresh pages are zero.
	data := bytes.Repeat([]byte("binder!"), 1000) // 7000 bytes: pages 1 and 2
	off := uint64(hostarch.PageSize + 100)
	if err := p.write(off, data); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(data)+200)
	if err := p.read(off-100, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	want := append(append(make([]byte, 100), data...), make([]byte, 100)...)
	if !bytes.Equal(got, want) {
		t.Fatal("read back differs from what was written")
	}

	if err := p.fillZero(off+10, 6000); err != nil {
		t.Fatalf("fillZero: %v", err)
	}
	if err := p.read(off, got[:7000]); err != nil {
		t.Fatal(err)
	}
	for i := range 7000 {
		wantByte := data[i]
		if i >= 10 && i < 6010 {
			wantByte = 0
		}
		if got[i] != wantByte {
			t.Fatalf("byte %d = %d after fillZero, want %d", i, got[i], wantByte)
		}
	}

	// copyFromUser copies from the sender's memory into the pages.
	src := bytes.Repeat([]byte("0123456789"), 900) // 9000 bytes, from sender address 5
	io := &usermem.BytesIO{Bytes: append(make([]byte, 5), src...)}
	if err := p.copyFromUser(ctx, io, 3*hostarch.PageSize+50, 5, uint64(len(src))); err != nil {
		t.Fatalf("copyFromUser: %v", err)
	}
	back := make([]byte, len(src))
	if err := p.read(3*hostarch.PageSize+50, back); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, src) {
		t.Fatal("copyFromUser data differs")
	}
	// A sender range that is not mapped fails and is EFAULT.
	if err := p.copyFromUser(ctx, io, 3*hostarch.PageSize, 5, uint64(len(src))+100); err == nil {
		t.Fatal("copyFromUser beyond the sender's memory succeeded")
	}

	// Pages that were never used, and ranges beyond the mapping: EFAULT.
	for _, c := range []struct{ off, n uint64 }{
		{0, 1},                               // page 0 not allocated
		{6 * hostarch.PageSize, 1},           // page 6 not allocated
		{5*hostarch.PageSize + 4000, 200},    // runs into page 6
		{testPages * hostarch.PageSize, 1},   // beyond
		{testPages*hostarch.PageSize - 1, 2}, // straddles the end
		{^uint64(0) - 3, 8},                  // overflow
	} {
		if err := p.write(c.off, make([]byte, c.n)); !errors.Is(err, linuxerr.EFAULT) {
			t.Errorf("write(%d, %d bytes) = %v, want EFAULT", c.off, c.n, err)
		}
		if err := p.fillZero(c.off, c.n); !errors.Is(err, linuxerr.EFAULT) {
			t.Errorf("fillZero(%d, %d) = %v, want EFAULT", c.off, c.n, err)
		}
	}
	if err := p.write(0, nil); err != nil {
		t.Errorf("empty write: %v", err)
	}
}

func TestPageRangeTranslate(t *testing.T) {
	p, ctx := newTestRange(t)
	mapRange(t, ctx, p, 0x10000)
	if err := p.useRange(1, 3); err != nil {
		t.Fatal(err)
	}
	if err := p.useRange(4, 5); err != nil {
		t.Fatal(err)
	}
	all := memmap.MappableRange{Start: 0, End: p.size()}
	pg := func(i, j uint64) memmap.MappableRange {
		return memmap.MappableRange{Start: i * hostarch.PageSize, End: j * hostarch.PageSize}
	}

	// A page that was never allocated is a bus error, with nothing translated.
	ts, err := checkTranslate(t, ctx, p, pg(0, 1), all)
	var be *memmap.BusError
	if len(ts) != 0 || !errors.As(err, &be) {
		t.Fatalf("Translate of a missing page = %v, %v; want a BusError", ts, err)
	}
	// Allocated pages translate read-only (and executable, for PROT_EXEC), up
	// to what optional allows.
	ts, err = checkTranslate(t, ctx, p, pg(1, 3), pg(0, 8))
	if err != nil || len(ts) == 0 || ts[0].Source.Start != pg(1, 1).Start || ts[len(ts)-1].Source.End != pg(3, 3).Start {
		t.Fatalf("Translate(pages 1-2) = %v, %v", ts, err)
	}
	for _, tr := range ts {
		if tr.Perms.Write || !tr.Perms.Read {
			t.Fatalf("translation perms %v, want read-only", tr.Perms)
		}
	}
	// A required range that reaches a missing page returns what it can.
	ts, err = checkTranslate(t, ctx, p, pg(2, 5), all)
	if !errors.As(err, &be) || len(ts) == 0 || ts[len(ts)-1].Source.End != pg(3, 3).Start {
		t.Fatalf("Translate(pages 2-4) = %v, %v; want page 2 and a BusError", ts, err)
	}
	// Pages used after the guest's first fault are translated by the next one.
	if err := p.useRange(3, 4); err != nil {
		t.Fatal(err)
	}
	ts, err = checkTranslate(t, ctx, p, pg(2, 5), all)
	if err != nil || ts[len(ts)-1].Source.End != pg(5, 5).Start {
		t.Fatalf("Translate(pages 2-4) after useRange = %v, %v", ts, err)
	}
	// Beyond the mapping (the guest mapped more than 4 MiB): bus error.
	if _, err := checkTranslate(t, ctx, p, pg(8, 9), pg(8, 16)); !errors.As(err, &be) {
		t.Fatalf("Translate beyond the buffer: %v, want a BusError", err)
	}
}

func TestPageRangeRelease(t *testing.T) {
	p, ctx := newTestRange(t)
	mapRange(t, ctx, p, 0x10000)
	if err := p.useRange(0, testPages); err != nil {
		t.Fatal(err)
	}
	if err := p.write(0, []byte("x")); err != nil {
		t.Fatal(err)
	}
	p.release()
	p.release() // idempotent
	if err := p.write(0, []byte("x")); !errors.Is(err, linuxerr.EFAULT) {
		t.Fatalf("write after release: %v, want EFAULT", err)
	}
	if err := p.useRange(0, 1); !errors.Is(err, linuxerr.ESRCH) {
		t.Fatalf("useRange after release: %v, want ESRCH", err)
	}
}
