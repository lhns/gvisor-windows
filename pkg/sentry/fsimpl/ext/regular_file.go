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
	"io"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
)

// pageChunk is the unit in which a file is brought into the page cache for
// mmap: 64 pages, so that a fault maps a good part of a binary or library at
// once while a sparse access does not read the whole file.
const pageChunk = 64 * hostarch.PageSize

// regularFileFD implements vfs.FileDescriptionImpl for regular files.
type regularFileFD struct {
	fileDescription

	// offMu protects off.
	offMu sync.Mutex
	off   int64
}

// PRead implements vfs.FileDescriptionImpl.PRead.
func (fd *regularFileFD) PRead(ctx context.Context, dst usermem.IOSequence, offset int64, opts vfs.ReadOptions) (int64, error) {
	if offset < 0 {
		return 0, linuxerr.EINVAL
	}
	if opts.Flags&^linux.RWF_HIPRI != 0 {
		return 0, linuxerr.EOPNOTSUPP
	}
	if dst.NumBytes() == 0 {
		return 0, nil
	}
	// Copies the data from the device straight into the destination.
	return dst.CopyOutFrom(ctx, &blockReader{r: fd.inode().data, off: offset})
}

// Read implements vfs.FileDescriptionImpl.Read.
func (fd *regularFileFD) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	fd.offMu.Lock()
	defer fd.offMu.Unlock()
	n, err := fd.PRead(ctx, dst, fd.off, opts)
	fd.off += n
	return n, err
}

// PWrite implements vfs.FileDescriptionImpl.PWrite.
func (fd *regularFileFD) PWrite(ctx context.Context, src usermem.IOSequence, offset int64, opts vfs.WriteOptions) (int64, error) {
	return 0, linuxerr.EBADF // the file was not opened for writing, as the filesystem is read-only
}

// Write implements vfs.FileDescriptionImpl.Write.
func (fd *regularFileFD) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	return 0, linuxerr.EBADF
}

// Seek implements vfs.FileDescriptionImpl.Seek.
func (fd *regularFileFD) Seek(ctx context.Context, offset int64, whence int32) (int64, error) {
	fd.offMu.Lock()
	defer fd.offMu.Unlock()
	switch whence {
	case linux.SEEK_SET:
	case linux.SEEK_CUR:
		offset += fd.off
	case linux.SEEK_END:
		offset += int64(fd.inode().size)
	default:
		return 0, linuxerr.EINVAL
	}
	if offset < 0 {
		return 0, linuxerr.EINVAL
	}
	fd.off = offset
	return offset, nil
}

// ConfigureMMap implements vfs.FileDescriptionImpl.ConfigureMMap.
func (fd *regularFileFD) ConfigureMMap(ctx context.Context, opts *memmap.MMapOpts) error {
	if opts.MaxPerms.Write && !opts.Private {
		return linuxerr.EACCES
	}
	return vfs.GenericConfigureMMap(&fd.vfsfd, fd.inode(), opts)
}

// Translate implements memmap.Mappable.Translate. The page cache is the
// file read from the device into the application memory file, in chunks of
// pageChunk, kept until the filesystem is released. The file is immutable, so
// the cache is always coherent.
func (in *inode) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	if at.Write {
		return nil, &memmap.BusError{Err: linuxerr.EROFS}
	}
	pgend, _ := hostarch.PageRoundUp(in.size)
	var beyondEOF bool
	if required.End > pgend {
		if required.Start >= pgend {
			return nil, &memmap.BusError{Err: io.EOF}
		}
		beyondEOF = true
		required.End = pgend
	}
	optional.End = min(optional.End, pgend)

	var ts []memmap.Translation
	for off := required.Start; off < required.End; {
		chunk := off / pageChunk
		fr, err := in.chunk(ctx, chunk, pgend)
		if err != nil {
			return ts, &memmap.BusError{Err: err}
		}
		start := chunk * pageChunk
		src := memmap.MappableRange{Start: max(start, optional.Start), End: min(start+fr.Length(), optional.End)}
		ts = append(ts, memmap.Translation{
			Source: src,
			File:   in.fs.memoryFile,
			Offset: fr.Start + (src.Start - start),
			Perms:  hostarch.ReadExecute,
		})
		off = start + fr.Length()
	}
	if beyondEOF {
		return ts, &memmap.BusError{Err: io.EOF}
	}
	return ts, nil
}

// chunk returns the page cache range holding chunk of the file, reading it
// if needed. pgend is the page-rounded size of the file.
func (in *inode) chunk(ctx context.Context, chunk, pgend uint64) (memmap.FileRange, error) {
	in.pagesMu.Lock()
	defer in.pagesMu.Unlock()
	if fr, ok := in.pages[chunk]; ok {
		return fr, nil
	}
	start := chunk * pageChunk
	length := min(pageChunk, pgend-start)
	buf := make([]byte, length) // zero beyond the end of the file
	if n, err := in.data.ReadAt(buf, int64(start)); n < len(buf) && err != io.EOF {
		return memmap.FileRange{}, err
	}
	mf := in.fs.memoryFile
	fr, err := mf.Allocate(length, pgalloc.AllocOpts{Kind: usage.PageCache, MemCgID: pgalloc.MemoryCgroupIDFromContext(ctx)})
	if err != nil {
		return memmap.FileRange{}, err
	}
	dsts, err := mf.MapInternal(fr, hostarch.Write)
	if err == nil {
		_, err = safemem.CopySeq(dsts, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf)))
	}
	if err != nil {
		mf.DecRef(fr)
		return memmap.FileRange{}, err
	}
	if in.pages == nil {
		in.pages = make(map[uint64]memmap.FileRange)
	}
	in.pages[chunk] = fr
	return fr, nil
}

// releasePages frees the page cache.
func (in *inode) releasePages() {
	in.pagesMu.Lock()
	defer in.pagesMu.Unlock()
	for _, fr := range in.pages {
		in.fs.memoryFile.DecRef(fr)
	}
	in.pages = nil
}

// blockReader adapts an io.ReaderAt to safemem.Reader.
type blockReader struct {
	r   io.ReaderAt
	off int64
}

// ReadToBlocks implements safemem.Reader.ReadToBlocks.
func (br *blockReader) ReadToBlocks(dsts safemem.BlockSeq) (uint64, error) {
	var done uint64
	var buf []byte
	for !dsts.IsEmpty() {
		dst := dsts.Head()
		n := min(dst.Len(), 64<<10)
		if len(buf) < n {
			buf = make([]byte, n)
		}
		m, err := br.r.ReadAt(buf[:n], br.off+int64(done))
		if m > 0 {
			if _, cerr := safemem.CopySeq(safemem.BlockSeqOf(dst.TakeFirst(m)), safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf[:m]))); cerr != nil {
				return done, cerr
			}
			done += uint64(m)
			dsts = dsts.DropFirst(m)
		}
		if err != nil {
			return done, err
		}
	}
	return done, nil
}
