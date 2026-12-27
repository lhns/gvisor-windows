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

package verifier

// The verifier log. Port of bpf_vlog_init, bpf_verifier_vlog,
// bpf_vlog_finalize and bpf_verifier_log_attr_valid of kernel/bpf/log.c
// (Linux a79543c1). The log is kept in memory and cut to the user's size at
// the end: the result is what the kernel's rotating (default) or fixed
// (BPF_LOG_FIXED) buffer holds.

import (
	"fmt"

	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// Log levels and flags of include/linux/bpf_verifier.h.
const (
	logLevel1 = 1
	logLevel2 = 2
	logStats  = 4
	logFixed  = 8
	logLevel  = logLevel1 | logLevel2
	logMask   = logLevel | logStats | logFixed
)

// maxLogSize is UINT_MAX >> 2.
const maxLogSize = 0xffffffff >> 2

type vlog struct {
	level uint32
	size  uint32
	buf   []byte
}

// newLog is bpf_vlog_init: the attributes must be sane (a buffer needs a
// level and the other way round).
func newLog(level, size uint32) (*vlog, error) {
	l := &vlog{level: level, size: size}
	if (size != 0) != (level != 0) || level&^logMask != 0 || size > maxLogSize {
		return l, linuxerr.EINVAL
	}
	return l, nil
}

// needed is bpf_verifier_log_needed.
func (l *vlog) needed() bool { return l.level != 0 }

// printf is verbose() / bpf_verifier_log_write.
func (l *vlog) printf(format string, args ...any) {
	if !l.needed() {
		return
	}
	l.buf = append(l.buf, fmt.Sprintf(format, args...)...)
}

// finalize is bpf_vlog_finalize: the bytes the user's buffer holds (without
// the terminating NUL) and ENOSPC if the log did not fit (len + NUL >
// size).
func (l *vlog) finalize() ([]byte, error) {
	if !l.needed() {
		return nil, nil
	}
	room := int(l.size) - 1 // one byte for the NUL
	if len(l.buf) <= room {
		return l.buf, nil
	}
	if room < 0 {
		room = 0
	}
	if l.level&logFixed != 0 {
		// A fixed log keeps the beginning.
		return l.buf[:room], linuxerr.ENOSPC
	}
	// A rotating log keeps the end.
	return l.buf[len(l.buf)-room:], linuxerr.ENOSPC
}
