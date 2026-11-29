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

// gvisor-windows: the data in executable file mappings, for platforms that patch
// the code they map (ADR 0029, docs/results/2w-java-dynstr-patching.md).

package mm

import (
	"io"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/mm/elfdata"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

// TextDataHints makes MMap find, for an executable mapping of an ELF file, the
// parts of the file that its executable segments hold as data (headers, symbol
// and string tables, relocations, read-only data), and hand them to an address
// space that implements platform.TextDataMapper with each mapping. Set by the
// platforms that patch code (winstub).
var TextDataHints bool

// textDataOf returns the data ranges of the ELF file behind id, or nil.
func textDataOf(ctx context.Context, id memmap.MappingIdentity) *memmap.TextData {
	fd, ok := id.(*vfs.FileDescription)
	if !ok {
		return nil
	}
	st, err := fd.Stat(ctx, vfs.StatOptions{Mask: linux.STATX_SIZE})
	if err != nil || st.Mask&linux.STATX_SIZE == 0 {
		return nil
	}
	rs := elfdata.Ranges(fdReader{ctx, fd}, int64(st.Size))
	if rs == nil {
		return nil
	}
	td := &memmap.TextData{Ranges: make([]memmap.MappableRange, len(rs))}
	for i, r := range rs {
		td.Ranges[i] = memmap.MappableRange{Start: r.Start, End: r.End}
	}
	return td
}

type fdReader struct {
	ctx context.Context
	fd  *vfs.FileDescription
}

// ReadAt implements io.ReaderAt.ReadAt.
func (r fdReader) ReadAt(b []byte, off int64) (int, error) {
	n := 0
	for n < len(b) {
		m, err := r.fd.PRead(r.ctx, usermem.BytesIOSequence(b[n:]), off+int64(n), vfs.ReadOptions{})
		n += int(m)
		if err != nil {
			return n, err
		}
		if m == 0 {
			return n, io.EOF
		}
	}
	return n, nil
}

// mapFileLocked maps the part ar of the pma at pseg into mm.as, as MapFileText
// with the data in it when the pma has text data and the address space takes it.
//
// +checklocksread:mm.activeMu
func (mm *MemoryManager) mapFileLocked(pseg pmaIterator, ar hostarch.AddrRange, perms hostarch.AccessType, precommit bool) error {
	pma := pseg.ValuePtr()
	fr := pseg.fileRangeOf(ar)
	if td := pma.textData; td != nil && perms.Execute {
		if tm, ok := mm.as.(platform.TextDataMapper); ok {
			lo := pma.textOff + uint64(ar.Start-pseg.Start())
			hi := lo + uint64(ar.Length())
			var data []hostarch.AddrRange
			for _, r := range td.Ranges {
				if s, e := max(r.Start, lo), min(r.End, hi); s < e {
					data = append(data, hostarch.AddrRange{Start: ar.Start + hostarch.Addr(s-lo), End: ar.Start + hostarch.Addr(e-lo)})
				}
			}
			if data != nil {
				return tm.MapFileText(ar.Start, pma.file, fr, perms, precommit, data)
			}
		}
	}
	return mm.as.MapFile(ar.Start, pma.file, fr, perms, precommit)
}
