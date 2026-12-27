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

package linux

import "testing"

// The numbers are what the C compiler yields for uapi/linux/android/binder.h
// and binderfs.h on a 64-bit target.
func TestBinderIoctlNumbers(t *testing.T) {
	for _, tc := range []struct {
		name string
		got  uint32
		want uint32
	}{
		{"BINDER_WRITE_READ", BINDER_WRITE_READ, 0xc0306201},
		{"BINDER_SET_MAX_THREADS", BINDER_SET_MAX_THREADS, 0x40046205},
		{"BINDER_SET_CONTEXT_MGR", BINDER_SET_CONTEXT_MGR, 0x40046207},
		{"BINDER_VERSION", BINDER_VERSION, 0xc0046209},
		{"BINDER_GET_NODE_DEBUG_INFO", BINDER_GET_NODE_DEBUG_INFO, 0xc018620b},
		{"BINDER_SET_CONTEXT_MGR_EXT", BINDER_SET_CONTEXT_MGR_EXT, 0x4018620d},
		{"BINDER_CTL_ADD", BINDER_CTL_ADD, 0xc1086201},
		{"BC_TRANSACTION", BC_TRANSACTION, 0x40406300},
		{"BC_ENTER_LOOPER", BC_ENTER_LOOPER, 0x630c},
		{"BR_ERROR", BR_ERROR, 0x80047200},
		{"BR_TRANSACTION", BR_TRANSACTION, 0x80407202},
		{"BR_TRANSACTION_SEC_CTX", BR_TRANSACTION_SEC_CTX, 0x80487202},
		{"BR_NOOP", BR_NOOP, 0x720c},
	} {
		if tc.got != tc.want {
			t.Errorf("%s = %#x, want %#x", tc.name, tc.got, tc.want)
		}
	}
}

func TestBinderObjectTypes(t *testing.T) {
	if got, want := BINDER_TYPE_BINDER, uint32(0x73622a85); got != want {
		t.Errorf("BINDER_TYPE_BINDER = %#x, want %#x", got, want)
	}
	if got, want := BINDER_TYPE_PTR, uint32(0x70742a85); got != want {
		t.Errorf("BINDER_TYPE_PTR = %#x, want %#x", got, want)
	}
}

func TestBinderStructSizes(t *testing.T) {
	for name, tc := range map[string][2]int{
		"binder_write_read":       {SizeOfBinderWriteRead, 48},
		"flat_binder_object":      {SizeOfFlatBinderObject, 24},
		"binder_buffer_object":    {SizeOfBinderBufferObject, 40},
		"binder_fd_array_object":  {SizeOfBinderFDArrayObject, 32},
		"binder_transaction_data": {SizeOfBinderTransactionData, 64},
		"binder_handle_cookie":    {SizeOfBinderHandleCookie, 12},
		"binder_pri_ptr_cookie":   {SizeOfBinderPriPtrCookie, 24},
		"binderfs_device":         {SizeOfBinderfsDevice, 264},
	} {
		if tc[0] != tc[1] {
			t.Errorf("sizeof(%s) = %d, want %d", name, tc[0], tc[1])
		}
	}
}

func TestBinderMarshalRoundTrip(t *testing.T) {
	in := BinderTransactionData{Target: 3, Cookie: 4, Code: 5, Flags: TF_ONE_WAY, SenderPID: -1, SenderEUID: 7, DataSize: 8, OffsetsSize: 9, DataBuffer: 10, DataOffsets: 11}
	buf := make([]byte, in.SizeBytes())
	in.MarshalBytes(buf)
	var out BinderTransactionData
	out.UnmarshalBytes(buf)
	if in != out {
		t.Errorf("round trip: got %+v, want %+v", out, in)
	}

	h := BinderHandleCookie{Handle: 1, Cookie: 2}
	buf = make([]byte, h.SizeBytes())
	h.MarshalBytes(buf)
	if buf[4] != 2 || buf[12-1] != 0 {
		t.Errorf("packed binder_handle_cookie: cookie must start at byte 4, got %v", buf)
	}
}
