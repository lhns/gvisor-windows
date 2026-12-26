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

package binder

import (
	goerrors "errors"
	"fmt"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// binderError is an error that is returned to userspace through the
// BINDER_WRITE_READ read buffer (a BR_ code) rather than as an errno.
//
// Ported from Linux drivers/android/binder/error.rs (mainline a79543c1).
type binderError struct {
	// reply is the BR_ code: BR_FAILED_REPLY or BR_DEAD_REPLY.
	reply uint32
	// source is the errno recorded in the thread's extended error; nil if none.
	source error
}

func (e *binderError) Error() string {
	if e.source != nil {
		return fmt.Sprintf("binder reply %#x: %v", e.reply, e.source)
	}
	return fmt.Sprintf("binder reply %#x", e.reply)
}

// newDead is BinderError::new_dead.
func newDead() *binderError {
	return &binderError{reply: linux.BR_DEAD_REPLY}
}

// newDeadWith is BR_DEAD_REPLY with an extended error param, as the C driver
// reports it (a dead target node or no context manager is -EINVAL there; Rust
// leaves the param unset).
func newDeadWith(source error) *binderError {
	return &binderError{reply: linux.BR_DEAD_REPLY, source: source}
}

// toBinderError is From<Error> for BinderError: ESRCH is a dead reply, any
// other errno a failed reply.
func toBinderError(err error) *binderError {
	if err == nil {
		return nil
	}
	if be, ok := err.(*binderError); ok {
		return be
	}
	reply := uint32(linux.BR_FAILED_REPLY)
	if linuxerr.Equals(linuxerr.ESRCH, err) {
		reply = linux.BR_DEAD_REPLY
	}
	return &binderError{reply: reply, source: err}
}

// errnoOf returns the positive errno of err, or 0 if it is not an errno error.
func errnoOf(err error) int32 {
	if err == nil {
		return 0
	}
	var e *errors.Error
	if goerrors.As(err, &e) {
		return int32(e.Errno())
	}
	return int32(linuxerr.EINVAL.Errno())
}
