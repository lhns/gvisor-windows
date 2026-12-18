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

package gofer

import (
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
)

// gvisor-windows, ADR 0066: the content identity of a regular file whose data the
// Sentry owns (forcePageCache), for the digest memo of the patched-text cache.
//
// contentGen is one word: the generation in the high 32 bits and the number of
// mutations in flight in the low 32. A mutation of the page cache calls
// contentBegin before it changes the cache and contentEnd after; each adds one to
// the generation, so two reads of the word that are equal and have nothing in
// flight bracket no change. (A plain odd/even seqlock breaks with two mutators:
// two begins make it even again.)

const (
	contentGenOne  = 1 << 32
	contentBusyOne = 1
)

// nextContentID is the last content ID given; IDs are never reused.
var nextContentID atomicbitops.Uint64

// ownsContent says whether the Sentry's page cache holds the file's data.
func (i *inode) ownsContent() bool {
	return i.fs.opts.forcePageCache && i.isRegularFile()
}

// contentBegin and contentEnd bracket a change of i.cache (what it holds, or the
// size that bounds it). They are called with the lock the change holds.
func (i *inode) contentBegin() {
	if i.fs.opts.forcePageCache {
		i.contentGen.Add(contentGenOne + contentBusyOne)
	}
}

func (i *inode) contentEnd() {
	if i.fs.opts.forcePageCache {
		i.contentGen.Add(contentGenOne - contentBusyOne)
	}
}

// writableMappingAdded is called with i.mapsMu locked after a mapping with
// writable true was added: while one exists the content may change without the
// Sentry, and the identity reports not ok.
func (i *inode) writableMappingAdded() {
	if i.fs.opts.forcePageCache {
		i.writableMapped.Store(1)
	}
}

// writableMappingRemoved is called with i.mapsMu locked after a mapping with
// writable true was removed. When the last one went, guest stores through it may
// have changed the pages without the Sentry: the generation moves on.
func (i *inode) writableMappingRemoved() {
	if !i.fs.opts.forcePageCache || i.writableMapped.Load() == 0 {
		return
	}
	for seg := i.mappings.FirstSegment(); seg.Ok(); seg = seg.NextSegment() {
		for m := range seg.Value() {
			if m.Writable {
				return
			}
		}
	}
	i.contentBegin()
	i.writableMapped.Store(0)
	i.contentEnd()
}

// contentGeneration returns the generation and whether it may be used (see
// memmap.ContentIdentity). Read at every call, not when the ID was given: a watched
// mount turns to InteropModeShared at run time when its watch ends
// (winfs_windows.go), and in that mode the host file may change under the cached
// pages without a bump.
func (i *inode) contentGeneration() (uint64, bool) {
	g := i.contentGen.Load()
	return g, g&(contentGenOne-1) == 0 && i.writableMapped.Load() == 0 && i.fs.opts.interop != InteropModeShared
}

// ContentID implements memmap.ContentIdentity.
func (d *dentry) ContentID() (uint64, func() (uint64, bool)) {
	i := d.inode
	if !i.ownsContent() {
		return 0, nil
	}
	id := i.contentID.Load()
	if id == 0 {
		// Given at the first request, not at creation: the same guarantees
		// (unique, never reused) without touching every place an inode is made.
		id = nextContentID.Add(1)
		if !i.contentID.CompareAndSwap(0, id) {
			id = i.contentID.Load()
		}
	}
	return id, i.contentGeneration
}

var _ memmap.ContentIdentity = (*dentry)(nil)
