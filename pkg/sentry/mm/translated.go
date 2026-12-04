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

// gvisor-windows: translated processes (ADR 0049). A process whose executable
// carries the translator note (elfdata.HasTranslatorNote) runs its application
// from a code cache the translator builds. The platform patches only the
// executable mappings of the translator's own file; the others stay byte-exact.

package mm

import (
	"errors"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/mm/elfdata"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

// TranslatedSupported is set by the platforms that run translated processes
// (winstub in native %fs mode). Otherwise the loader refuses them.
var TranslatedSupported bool

// fileKey identifies a file: device, inode, size and modification time.
type fileKey = textDataKey

// translatorKeyOf returns the identity of fd's file. ok is false if the file
// system does not report the inode.
func translatorKeyOf(ctx context.Context, fd *vfs.FileDescription) (k fileKey, ok bool) {
	const need = linux.STATX_SIZE | linux.STATX_INO | linux.STATX_MTIME
	st, err := fd.Stat(ctx, vfs.StatOptions{Mask: need})
	if err != nil || st.Mask&need != need {
		return fileKey{}, false
	}
	return fileKey{st.DevMajor, st.DevMinor, st.Ino, st.Size, st.Mtime.Sec, st.Mtime.Nsec}, true
}

// HasTranslatorNote reports whether the ELF file fd carries the translator note.
func HasTranslatorNote(ctx context.Context, fd *vfs.FileDescription) bool {
	const need = linux.STATX_SIZE
	st, err := fd.Stat(ctx, vfs.StatOptions{Mask: need})
	if err != nil || st.Mask&need != need {
		return false
	}
	return elfdata.HasTranslatorNote(fdReader{ctx, fd}, int64(st.Size))
}

// SetTranslator makes mm a translated address space whose translator is the
// file of fd (the executable). Call it before anything is mapped.
func (mm *MemoryManager) SetTranslator(ctx context.Context, fd *vfs.FileDescription) error {
	k, ok := translatorKeyOf(ctx, fd)
	if !ok {
		return errors.New("the translator's file has no stable identity")
	}
	mm.activeMu.Lock()
	mm.translated, mm.translator = true, k
	mm.activeMu.Unlock()
	return nil
}

func (mm *MemoryManager) isTranslated() bool {
	mm.activeMu.RLock()
	defer mm.activeMu.RUnlock()
	return mm.translated
}

// isTranslatorFile reports whether id is a file of the translator, in a translated
// address space. Normal processes pay one lock and no stat.
func (mm *MemoryManager) isTranslatorFile(ctx context.Context, id memmap.MappingIdentity) bool {
	mm.activeMu.RLock()
	translated, want := mm.translated, mm.translator
	mm.activeMu.RUnlock()
	if !translated {
		return false
	}
	fd, ok := id.(*vfs.FileDescription)
	if !ok {
		return false
	}
	k, ok := translatorKeyOf(ctx, fd)
	return ok && k == want
}
