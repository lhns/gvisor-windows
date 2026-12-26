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

package ebpffd

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/ebpf"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Map is a map object of the sandbox: a maps.Map with an ID and a reference
// count (fds and pins; programs later). The last reference releases the map
// and frees its ID. Follows struct bpf_map and bpf_map_put (Linux a79543c1).
type Map struct {
	refs atomicbitops.Int64
	reg  *ebpf.Registry
	id   uint32
	m    maps.Map
	// rb is the ring buffer state of a RINGBUF map.
	rb *ringbuf
}

// MapParams is what NewMap needs from the sandbox.
type MapParams struct {
	Reg *ebpf.Registry
	MF  *pgalloc.MemoryFile
	// MemCgID is the memory cgroup the ring buffer pages are charged to.
	MemCgID uint32
	// NCPU is the possible-CPU count of /sys/devices/system/cpu/possible.
	NCPU         int
	NetDevExists func(ifindex int32) bool
}

// NewMap creates a map of the given spec, charges it to the cap and gives it
// an ID. The caller owns the one reference of the result.
func NewMap(spec maps.Spec, p MapParams) (*Map, error) {
	isRingbuf := spec.Type == linux.BPF_MAP_TYPE_RINGBUF
	rb := &ringbuf{mf: p.MF}
	env := maps.Env{
		NCPU: p.NCPU,
		Charge: func(n uint64) error {
			if err := p.Reg.Charge(n); err != nil {
				return err
			}
			// Ring buffer pages are counted by the memory file.
			if !isRingbuf && usage.MemoryAccounting != nil {
				usage.MemoryAccounting.Inc(n, usage.System, 0)
			}
			return nil
		},
		Uncharge: func(n uint64) {
			p.Reg.Uncharge(n)
			if !isRingbuf && usage.MemoryAccounting != nil {
				usage.MemoryAccounting.Dec(n, usage.System, 0)
			}
		},
		AllocRingbuf: func(dataSize uint64) (maps.RingbufMemory, error) {
			return rb.alloc(dataSize, p.MemCgID)
		},
		NetDevExists: p.NetDevExists,
	}
	m, err := maps.New(spec, env)
	if err != nil {
		return nil, err
	}
	id, err := p.Reg.AllocMapID()
	if err != nil {
		m.Release()
		return nil, err
	}
	o := &Map{reg: p.Reg, id: id, m: m}
	o.refs.Store(1)
	if isRingbuf {
		o.rb = rb
		rb.ring = m.(maps.Ringbuf)
		rb.start()
	}
	return o, nil
}

// IncRef takes a reference.
func (o *Map) IncRef() {
	o.refs.Add(1)
}

// DecRef drops a reference; the last one frees the map and its ID.
func (o *Map) DecRef(context.Context) {
	switch v := o.refs.Add(-1); {
	case v < 0:
		panic("ebpffd: map reference count below zero")
	case v == 0:
		if o.rb != nil {
			o.rb.stopNotifier()
		}
		o.m.Release()
		o.reg.FreeMapID(o.id)
	}
}

// ID returns the map ID.
func (o *Map) ID() uint32 { return o.id }

// Impl returns the map.
func (o *Map) Impl() maps.Map { return o.m }

// ringbuf is the Sentry side of a RINGBUF map: its memory-file pages, the
// mappable of its fd and the wakeup of pollers.
type ringbuf struct {
	mf    *pgalloc.MemoryFile
	fr    memmap.FileRange
	nData uint64 // data pages
	ring  maps.Ringbuf

	queue waiter.Queue
	// kick carries the "a record was committed" notification from the ring,
	// which must not call into epoll (it runs inside hooks, under netstack
	// locks), to a goroutine that does. Capacity 1: a pending kick covers
	// every commit before it is consumed.
	kick chan struct{}
	stop chan struct{}
}

// alloc is Env.AllocRingbuf: a consumer page, a producer page and the data
// pages in the memory file (ringbuf_map_alloc / bpf_ringbuf_alloc).
func (rb *ringbuf) alloc(dataSize uint64, memCgID uint32) (maps.RingbufMemory, error) {
	pg := uint64(hostarch.PageSize)
	rb.nData = dataSize / pg
	fr, err := rb.mf.Allocate((2+rb.nData)*pg, pgalloc.AllocOpts{Kind: usage.Anonymous, MemCgID: memCgID})
	if err != nil {
		return maps.RingbufMemory{}, linuxerr.ENOMEM
	}
	rb.fr = fr
	var mem maps.RingbufMemory
	page := func(i uint64) (safemem.Block, error) {
		bs, err := rb.mf.MapInternal(memmap.FileRange{Start: fr.Start + i*pg, End: fr.Start + (i+1)*pg}, hostarch.ReadWrite)
		if err != nil {
			return safemem.Block{}, err
		}
		return bs.Head(), nil
	}
	fail := func(err error) (maps.RingbufMemory, error) {
		rb.mf.DecRef(fr)
		return maps.RingbufMemory{}, linuxerr.ENOMEM
	}
	if mem.Consumer, err = page(0); err != nil {
		return fail(err)
	}
	if mem.Producer, err = page(1); err != nil {
		return fail(err)
	}
	if mem.Data, err = rb.mf.MapInternal(memmap.FileRange{Start: fr.Start + 2*pg, End: fr.End}, hostarch.ReadWrite); err != nil {
		return fail(err)
	}
	mem.Release = func() { rb.mf.DecRef(fr) }
	return mem, nil
}

// start sets up the wakeup of pollers. Before the map is published.
func (rb *ringbuf) start() {
	rb.kick = make(chan struct{}, 1)
	rb.stop = make(chan struct{})
	rb.ring.SetNotify(func() {
		select {
		case rb.kick <- struct{}{}:
		default:
		}
	})
	go func() {
		for {
			select {
			case <-rb.kick:
				rb.queue.Notify(waiter.ReadableEvents)
			case <-rb.stop:
				return
			}
		}
	}()
}

func (rb *ringbuf) stopNotifier() {
	close(rb.stop)
}

// mappable is the Mappable of a ring buffer fd (ringbuf_map_mmap_kern): file
// page 0 is the consumer page, page 1 the producer page, then the data pages
// twice back to back, so a record that wraps is contiguous.
type mappable struct {
	rb *ringbuf
}

var _ memmap.Mappable = (*mappable)(nil)

func (m *mappable) totalSize() uint64 {
	return (2 + 2*m.rb.nData) * hostarch.PageSize
}

// checkWritable allows a writable mapping of the consumer page only.
func checkWritable(writable bool, offset, length uint64) error {
	if writable && (offset != 0 || length != hostarch.PageSize) {
		return linuxerr.EPERM
	}
	return nil
}

// AddMapping implements memmap.Mappable.AddMapping.
func (m *mappable) AddMapping(_ context.Context, _ memmap.MappingSpace, ar hostarch.AddrRange, offset uint64, writable bool) error {
	return checkWritable(writable, offset, uint64(ar.Length()))
}

// RemoveMapping implements memmap.Mappable.RemoveMapping.
func (*mappable) RemoveMapping(context.Context, memmap.MappingSpace, hostarch.AddrRange, uint64, bool) {
}

// CopyMapping implements memmap.Mappable.CopyMapping. mremap must not grow a
// writable consumer mapping past its page.
func (m *mappable) CopyMapping(_ context.Context, _ memmap.MappingSpace, _, dstAR hostarch.AddrRange, offset uint64, writable bool) error {
	return checkWritable(writable, offset, uint64(dstAR.Length()))
}

// Translate implements memmap.Mappable.Translate.
func (m *mappable) Translate(_ context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	pg := uint64(hostarch.PageSize)
	total := m.totalSize()
	if required.End > total {
		return nil, &memmap.BusError{Err: linuxerr.EFAULT}
	}
	end := optional.End
	if end > total {
		end = total
	}
	dataBytes := m.rb.nData * pg
	var ts []memmap.Translation
	for cur := required.Start; cur < end; {
		var segEnd, phys uint64
		perms := hostarch.Read
		switch {
		case cur < pg:
			segEnd, phys = pg, m.rb.fr.Start+cur
			perms = hostarch.ReadWrite
		case cur < 2*pg:
			segEnd, phys = 2*pg, m.rb.fr.Start+cur
		default:
			within := (cur - 2*pg) % dataBytes
			segEnd = cur + dataBytes - within
			phys = m.rb.fr.Start + 2*pg + within
		}
		if segEnd > end {
			segEnd = end
		}
		if !perms.SupersetOf(at) {
			return ts, &memmap.BusError{Err: linuxerr.EFAULT}
		}
		ts = append(ts, memmap.Translation{
			Source: memmap.MappableRange{Start: cur, End: segEnd},
			File:   m.rb.mf,
			Offset: phys,
			Perms:  perms,
		})
		cur = segEnd
	}
	return ts, nil
}

// MayUseHugepages implements memmap.Mappable.MayUseHugepages.
func (*mappable) MayUseHugepages() bool { return false }

// InvalidateUnsavable implements memmap.Mappable.InvalidateUnsavable.
func (*mappable) InvalidateUnsavable(context.Context) error { return nil }
