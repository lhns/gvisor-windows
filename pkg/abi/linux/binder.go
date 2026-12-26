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

import "gvisor.dev/gvisor/pkg/hostarch"

// The 64-bit Android binder uapi: include/uapi/linux/android/binder.h and
// binderfs.h (mainline a79543c1). binder_size_t and binder_uintptr_t are
// uint64 and the protocol version is 8; there is no 32-bit variant. There is
// no go_marshal here, so the structs have hand-written marshalling.

// BINDERFS_SUPER_MAGIC is the statfs magic of binderfs (include/uapi/linux/magic.h).
const BINDERFS_SUPER_MAGIC = 0x6c6f6f70

// BINDER_CURRENT_PROTOCOL_VERSION is the protocol version of the driver.
const BINDER_CURRENT_PROTOCOL_VERSION = 8

// BinderPackChars is B_PACK_CHARS.
func BinderPackChars(c1, c2, c3, c4 byte) uint32 {
	return uint32(c1)<<24 | uint32(c2)<<16 | uint32(c3)<<8 | uint32(c4)
}

const bTypeLarge = 0x85

// Binder object types.
var (
	BINDER_TYPE_BINDER      = BinderPackChars('s', 'b', '*', bTypeLarge)
	BINDER_TYPE_WEAK_BINDER = BinderPackChars('w', 'b', '*', bTypeLarge)
	BINDER_TYPE_HANDLE      = BinderPackChars('s', 'h', '*', bTypeLarge)
	BINDER_TYPE_WEAK_HANDLE = BinderPackChars('w', 'h', '*', bTypeLarge)
	BINDER_TYPE_FD          = BinderPackChars('f', 'd', '*', bTypeLarge)
	BINDER_TYPE_FDA         = BinderPackChars('f', 'd', 'a', bTypeLarge)
	BINDER_TYPE_PTR         = BinderPackChars('p', 't', '*', bTypeLarge)
)

// flat_binder_object flags.
const (
	FLAT_BINDER_FLAG_PRIORITY_MASK    = 0xff
	FLAT_BINDER_FLAG_ACCEPTS_FDS      = 0x100
	FLAT_BINDER_FLAG_TXN_SECURITY_CTX = 0x1000
)

// BINDER_BUFFER_FLAG_HAS_PARENT is a binder_buffer_object flag.
const BINDER_BUFFER_FLAG_HAS_PARENT = 0x01

// Transaction flags (enum transaction_flags).
const (
	TF_ONE_WAY        = 0x01
	TF_ROOT_OBJECT    = 0x04
	TF_STATUS_CODE    = 0x08
	TF_ACCEPT_FDS     = 0x10
	TF_CLEAR_BUF      = 0x20
	TF_UPDATE_TXN     = 0x40
	TF_DEFER_COMPLETE = 0x80
)

// BINDERFS_MAX_NAME is the longest device name binderfs accepts.
const BINDERFS_MAX_NAME = 255

// SizeOfBinderfsDevice is sizeof(struct binderfs_device).
const SizeOfBinderfsDevice = BINDERFS_MAX_NAME + 1 + 8

// BinderfsDevice is struct binderfs_device.
type BinderfsDevice struct {
	Name  [BINDERFS_MAX_NAME + 1]byte
	Major uint32
	Minor uint32
}

// SizeBytes returns the marshalled size of b.
func (b *BinderfsDevice) SizeBytes() int { return SizeOfBinderfsDevice }

// MarshalBytes writes b to dst, which must hold SizeOfBinderfsDevice bytes.
func (b *BinderfsDevice) MarshalBytes(dst []byte) []byte {
	copy(dst, b.Name[:])
	hostarch.ByteOrder.PutUint32(dst[BINDERFS_MAX_NAME+1:], b.Major)
	hostarch.ByteOrder.PutUint32(dst[BINDERFS_MAX_NAME+5:], b.Minor)
	return dst[SizeOfBinderfsDevice:]
}

// UnmarshalBytes reads b from src, which must hold SizeOfBinderfsDevice bytes.
func (b *BinderfsDevice) UnmarshalBytes(src []byte) []byte {
	copy(b.Name[:], src)
	b.Major = hostarch.ByteOrder.Uint32(src[BINDERFS_MAX_NAME+1:])
	b.Minor = hostarch.ByteOrder.Uint32(src[BINDERFS_MAX_NAME+5:])
	return src[SizeOfBinderfsDevice:]
}

// Binder ioctls.
var (
	BINDER_WRITE_READ                   = IOWR('b', 1, SizeOfBinderWriteRead)
	BINDER_SET_IDLE_TIMEOUT             = IOW('b', 3, 8)
	BINDER_SET_MAX_THREADS              = IOW('b', 5, 4)
	BINDER_SET_IDLE_PRIORITY            = IOW('b', 6, 4)
	BINDER_SET_CONTEXT_MGR              = IOW('b', 7, 4)
	BINDER_THREAD_EXIT                  = IOW('b', 8, 4)
	BINDER_VERSION                      = IOWR('b', 9, SizeOfBinderVersion)
	BINDER_GET_NODE_DEBUG_INFO          = IOWR('b', 11, SizeOfBinderNodeDebugInfo)
	BINDER_GET_NODE_INFO_FOR_REF        = IOWR('b', 12, SizeOfBinderNodeInfoForRef)
	BINDER_SET_CONTEXT_MGR_EXT          = IOW('b', 13, SizeOfFlatBinderObject)
	BINDER_FREEZE                       = IOW('b', 14, SizeOfBinderFreezeInfo)
	BINDER_GET_FROZEN_INFO              = IOWR('b', 15, SizeOfBinderFrozenStatusInfo)
	BINDER_ENABLE_ONEWAY_SPAM_DETECTION = IOW('b', 16, 4)
	BINDER_GET_EXTENDED_ERROR           = IOWR('b', 17, SizeOfBinderExtendedError)

	// BINDER_CTL_ADD is the only ioctl of binder-control.
	BINDER_CTL_ADD = IOWR('b', 1, SizeOfBinderfsDevice)
)

// Binder driver return protocol (BR_*), read from the device.
var (
	BR_ERROR                          = IOR('r', 0, 4)
	BR_OK                             = IO('r', 1)
	BR_TRANSACTION_SEC_CTX            = IOR('r', 2, SizeOfBinderTransactionDataSecctx)
	BR_TRANSACTION                    = IOR('r', 2, SizeOfBinderTransactionData)
	BR_REPLY                          = IOR('r', 3, SizeOfBinderTransactionData)
	BR_ACQUIRE_RESULT                 = IOR('r', 4, 4)
	BR_DEAD_REPLY                     = IO('r', 5)
	BR_TRANSACTION_COMPLETE           = IO('r', 6)
	BR_INCREFS                        = IOR('r', 7, SizeOfBinderPtrCookie)
	BR_ACQUIRE                        = IOR('r', 8, SizeOfBinderPtrCookie)
	BR_RELEASE                        = IOR('r', 9, SizeOfBinderPtrCookie)
	BR_DECREFS                        = IOR('r', 10, SizeOfBinderPtrCookie)
	BR_ATTEMPT_ACQUIRE                = IOR('r', 11, SizeOfBinderPriPtrCookie)
	BR_NOOP                           = IO('r', 12)
	BR_SPAWN_LOOPER                   = IO('r', 13)
	BR_FINISHED                       = IO('r', 14)
	BR_DEAD_BINDER                    = IOR('r', 15, 8)
	BR_CLEAR_DEATH_NOTIFICATION_DONE  = IOR('r', 16, 8)
	BR_FAILED_REPLY                   = IO('r', 17)
	BR_FROZEN_REPLY                   = IO('r', 18)
	BR_ONEWAY_SPAM_SUSPECT            = IO('r', 19)
	BR_TRANSACTION_PENDING_FROZEN     = IO('r', 20)
	BR_FROZEN_BINDER                  = IOR('r', 21, SizeOfBinderFrozenStateInfo)
	BR_CLEAR_FREEZE_NOTIFICATION_DONE = IOR('r', 22, 8)
)

// Binder driver command protocol (BC_*), written to the device.
var (
	BC_TRANSACTION                 = IOW('c', 0, SizeOfBinderTransactionData)
	BC_REPLY                       = IOW('c', 1, SizeOfBinderTransactionData)
	BC_ACQUIRE_RESULT              = IOW('c', 2, 4)
	BC_FREE_BUFFER                 = IOW('c', 3, 8)
	BC_INCREFS                     = IOW('c', 4, 4)
	BC_ACQUIRE                     = IOW('c', 5, 4)
	BC_RELEASE                     = IOW('c', 6, 4)
	BC_DECREFS                     = IOW('c', 7, 4)
	BC_INCREFS_DONE                = IOW('c', 8, SizeOfBinderPtrCookie)
	BC_ACQUIRE_DONE                = IOW('c', 9, SizeOfBinderPtrCookie)
	BC_ATTEMPT_ACQUIRE             = IOW('c', 10, SizeOfBinderPriDesc)
	BC_REGISTER_LOOPER             = IO('c', 11)
	BC_ENTER_LOOPER                = IO('c', 12)
	BC_EXIT_LOOPER                 = IO('c', 13)
	BC_REQUEST_DEATH_NOTIFICATION  = IOW('c', 14, SizeOfBinderHandleCookie)
	BC_CLEAR_DEATH_NOTIFICATION    = IOW('c', 15, SizeOfBinderHandleCookie)
	BC_DEAD_BINDER_DONE            = IOW('c', 16, 8)
	BC_TRANSACTION_SG              = IOW('c', 17, SizeOfBinderTransactionDataSg)
	BC_REPLY_SG                    = IOW('c', 18, SizeOfBinderTransactionDataSg)
	BC_REQUEST_FREEZE_NOTIFICATION = IOW('c', 19, SizeOfBinderHandleCookie)
	BC_CLEAR_FREEZE_NOTIFICATION   = IOW('c', 20, SizeOfBinderHandleCookie)
	BC_FREEZE_NOTIFICATION_DONE    = IOW('c', 21, 8)
)

// SizeOfBinderObjectHeader is sizeof(struct binder_object_header).
const SizeOfBinderObjectHeader = 4

// BinderObjectHeader is struct binder_object_header.
type BinderObjectHeader struct {
	Type uint32
}

// SizeBytes returns the marshalled size of b.
func (b *BinderObjectHeader) SizeBytes() int { return SizeOfBinderObjectHeader }

// MarshalBytes writes b to dst, which must hold SizeOfBinderObjectHeader bytes.
func (b *BinderObjectHeader) MarshalBytes(dst []byte) []byte {
	hostarch.ByteOrder.PutUint32(dst[0:], b.Type)
	return dst[SizeOfBinderObjectHeader:]
}

// UnmarshalBytes reads b from src, which must hold SizeOfBinderObjectHeader bytes.
func (b *BinderObjectHeader) UnmarshalBytes(src []byte) []byte {
	b.Type = hostarch.ByteOrder.Uint32(src[0:])
	return src[SizeOfBinderObjectHeader:]
}

// SizeOfFlatBinderObject is sizeof(struct flat_binder_object).
const SizeOfFlatBinderObject = 24

// FlatBinderObject is struct flat_binder_object.
type FlatBinderObject struct {
	Type   uint32
	Flags  uint32
	Binder uint64 // union with Handle (low 32 bits)
	Cookie uint64
}

// SizeBytes returns the marshalled size of b.
func (b *FlatBinderObject) SizeBytes() int { return SizeOfFlatBinderObject }

// MarshalBytes writes b to dst, which must hold SizeOfFlatBinderObject bytes.
func (b *FlatBinderObject) MarshalBytes(dst []byte) []byte {
	hostarch.ByteOrder.PutUint32(dst[0:], b.Type)
	hostarch.ByteOrder.PutUint32(dst[4:], b.Flags)
	hostarch.ByteOrder.PutUint64(dst[8:], b.Binder)
	hostarch.ByteOrder.PutUint64(dst[16:], b.Cookie)
	return dst[SizeOfFlatBinderObject:]
}

// UnmarshalBytes reads b from src, which must hold SizeOfFlatBinderObject bytes.
func (b *FlatBinderObject) UnmarshalBytes(src []byte) []byte {
	b.Type = hostarch.ByteOrder.Uint32(src[0:])
	b.Flags = hostarch.ByteOrder.Uint32(src[4:])
	b.Binder = hostarch.ByteOrder.Uint64(src[8:])
	b.Cookie = hostarch.ByteOrder.Uint64(src[16:])
	return src[SizeOfFlatBinderObject:]
}

// SizeOfBinderFDObject is sizeof(struct binder_fd_object).
const SizeOfBinderFDObject = 24

// BinderFDObject is struct binder_fd_object.
type BinderFDObject struct {
	Type     uint32
	PadFlags uint32
	FD       uint64 // union with PadBinder; the fd is the low 32 bits
	Cookie   uint64
}

// SizeBytes returns the marshalled size of b.
func (b *BinderFDObject) SizeBytes() int { return SizeOfBinderFDObject }

// MarshalBytes writes b to dst, which must hold SizeOfBinderFDObject bytes.
func (b *BinderFDObject) MarshalBytes(dst []byte) []byte {
	hostarch.ByteOrder.PutUint32(dst[0:], b.Type)
	hostarch.ByteOrder.PutUint32(dst[4:], b.PadFlags)
	hostarch.ByteOrder.PutUint64(dst[8:], b.FD)
	hostarch.ByteOrder.PutUint64(dst[16:], b.Cookie)
	return dst[SizeOfBinderFDObject:]
}

// UnmarshalBytes reads b from src, which must hold SizeOfBinderFDObject bytes.
func (b *BinderFDObject) UnmarshalBytes(src []byte) []byte {
	b.Type = hostarch.ByteOrder.Uint32(src[0:])
	b.PadFlags = hostarch.ByteOrder.Uint32(src[4:])
	b.FD = hostarch.ByteOrder.Uint64(src[8:])
	b.Cookie = hostarch.ByteOrder.Uint64(src[16:])
	return src[SizeOfBinderFDObject:]
}

// SizeOfBinderBufferObject is sizeof(struct binder_buffer_object).
const SizeOfBinderBufferObject = 40

// BinderBufferObject is struct binder_buffer_object.
type BinderBufferObject struct {
	Type         uint32
	Flags        uint32
	Buffer       uint64
	Length       uint64
	Parent       uint64
	ParentOffset uint64
}

// SizeBytes returns the marshalled size of b.
func (b *BinderBufferObject) SizeBytes() int { return SizeOfBinderBufferObject }

// MarshalBytes writes b to dst, which must hold SizeOfBinderBufferObject bytes.
func (b *BinderBufferObject) MarshalBytes(dst []byte) []byte {
	hostarch.ByteOrder.PutUint32(dst[0:], b.Type)
	hostarch.ByteOrder.PutUint32(dst[4:], b.Flags)
	hostarch.ByteOrder.PutUint64(dst[8:], b.Buffer)
	hostarch.ByteOrder.PutUint64(dst[16:], b.Length)
	hostarch.ByteOrder.PutUint64(dst[24:], b.Parent)
	hostarch.ByteOrder.PutUint64(dst[32:], b.ParentOffset)
	return dst[SizeOfBinderBufferObject:]
}

// UnmarshalBytes reads b from src, which must hold SizeOfBinderBufferObject bytes.
func (b *BinderBufferObject) UnmarshalBytes(src []byte) []byte {
	b.Type = hostarch.ByteOrder.Uint32(src[0:])
	b.Flags = hostarch.ByteOrder.Uint32(src[4:])
	b.Buffer = hostarch.ByteOrder.Uint64(src[8:])
	b.Length = hostarch.ByteOrder.Uint64(src[16:])
	b.Parent = hostarch.ByteOrder.Uint64(src[24:])
	b.ParentOffset = hostarch.ByteOrder.Uint64(src[32:])
	return src[SizeOfBinderBufferObject:]
}

// SizeOfBinderFDArrayObject is sizeof(struct binder_fd_array_object).
const SizeOfBinderFDArrayObject = 32

// BinderFDArrayObject is struct binder_fd_array_object.
type BinderFDArrayObject struct {
	Type         uint32
	Pad          uint32
	NumFDs       uint64
	Parent       uint64
	ParentOffset uint64
}

// SizeBytes returns the marshalled size of b.
func (b *BinderFDArrayObject) SizeBytes() int { return SizeOfBinderFDArrayObject }

// MarshalBytes writes b to dst, which must hold SizeOfBinderFDArrayObject bytes.
func (b *BinderFDArrayObject) MarshalBytes(dst []byte) []byte {
	hostarch.ByteOrder.PutUint32(dst[0:], b.Type)
	hostarch.ByteOrder.PutUint32(dst[4:], b.Pad)
	hostarch.ByteOrder.PutUint64(dst[8:], b.NumFDs)
	hostarch.ByteOrder.PutUint64(dst[16:], b.Parent)
	hostarch.ByteOrder.PutUint64(dst[24:], b.ParentOffset)
	return dst[SizeOfBinderFDArrayObject:]
}

// UnmarshalBytes reads b from src, which must hold SizeOfBinderFDArrayObject bytes.
func (b *BinderFDArrayObject) UnmarshalBytes(src []byte) []byte {
	b.Type = hostarch.ByteOrder.Uint32(src[0:])
	b.Pad = hostarch.ByteOrder.Uint32(src[4:])
	b.NumFDs = hostarch.ByteOrder.Uint64(src[8:])
	b.Parent = hostarch.ByteOrder.Uint64(src[16:])
	b.ParentOffset = hostarch.ByteOrder.Uint64(src[24:])
	return src[SizeOfBinderFDArrayObject:]
}

// SizeOfBinderWriteRead is sizeof(struct binder_write_read).
const SizeOfBinderWriteRead = 48

// BinderWriteRead is struct binder_write_read.
type BinderWriteRead struct {
	WriteSize     uint64
	WriteConsumed uint64
	WriteBuffer   uint64
	ReadSize      uint64
	ReadConsumed  uint64
	ReadBuffer    uint64
}

// SizeBytes returns the marshalled size of b.
func (b *BinderWriteRead) SizeBytes() int { return SizeOfBinderWriteRead }

// MarshalBytes writes b to dst, which must hold SizeOfBinderWriteRead bytes.
func (b *BinderWriteRead) MarshalBytes(dst []byte) []byte {
	hostarch.ByteOrder.PutUint64(dst[0:], b.WriteSize)
	hostarch.ByteOrder.PutUint64(dst[8:], b.WriteConsumed)
	hostarch.ByteOrder.PutUint64(dst[16:], b.WriteBuffer)
	hostarch.ByteOrder.PutUint64(dst[24:], b.ReadSize)
	hostarch.ByteOrder.PutUint64(dst[32:], b.ReadConsumed)
	hostarch.ByteOrder.PutUint64(dst[40:], b.ReadBuffer)
	return dst[SizeOfBinderWriteRead:]
}

// UnmarshalBytes reads b from src, which must hold SizeOfBinderWriteRead bytes.
func (b *BinderWriteRead) UnmarshalBytes(src []byte) []byte {
	b.WriteSize = hostarch.ByteOrder.Uint64(src[0:])
	b.WriteConsumed = hostarch.ByteOrder.Uint64(src[8:])
	b.WriteBuffer = hostarch.ByteOrder.Uint64(src[16:])
	b.ReadSize = hostarch.ByteOrder.Uint64(src[24:])
	b.ReadConsumed = hostarch.ByteOrder.Uint64(src[32:])
	b.ReadBuffer = hostarch.ByteOrder.Uint64(src[40:])
	return src[SizeOfBinderWriteRead:]
}

// SizeOfBinderVersion is sizeof(struct binder_version).
const SizeOfBinderVersion = 4

// BinderVersion is struct binder_version.
type BinderVersion struct {
	ProtocolVersion int32
}

// SizeBytes returns the marshalled size of b.
func (b *BinderVersion) SizeBytes() int { return SizeOfBinderVersion }

// MarshalBytes writes b to dst, which must hold SizeOfBinderVersion bytes.
func (b *BinderVersion) MarshalBytes(dst []byte) []byte {
	hostarch.ByteOrder.PutUint32(dst[0:], uint32(b.ProtocolVersion))
	return dst[SizeOfBinderVersion:]
}

// UnmarshalBytes reads b from src, which must hold SizeOfBinderVersion bytes.
func (b *BinderVersion) UnmarshalBytes(src []byte) []byte {
	b.ProtocolVersion = int32(hostarch.ByteOrder.Uint32(src[0:]))
	return src[SizeOfBinderVersion:]
}

// SizeOfBinderNodeDebugInfo is sizeof(struct binder_node_debug_info).
const SizeOfBinderNodeDebugInfo = 24

// BinderNodeDebugInfo is struct binder_node_debug_info.
type BinderNodeDebugInfo struct {
	Ptr          uint64
	Cookie       uint64
	HasStrongRef uint32
	HasWeakRef   uint32
}

// SizeBytes returns the marshalled size of b.
func (b *BinderNodeDebugInfo) SizeBytes() int { return SizeOfBinderNodeDebugInfo }

// MarshalBytes writes b to dst, which must hold SizeOfBinderNodeDebugInfo bytes.
func (b *BinderNodeDebugInfo) MarshalBytes(dst []byte) []byte {
	hostarch.ByteOrder.PutUint64(dst[0:], b.Ptr)
	hostarch.ByteOrder.PutUint64(dst[8:], b.Cookie)
	hostarch.ByteOrder.PutUint32(dst[16:], b.HasStrongRef)
	hostarch.ByteOrder.PutUint32(dst[20:], b.HasWeakRef)
	return dst[SizeOfBinderNodeDebugInfo:]
}

// UnmarshalBytes reads b from src, which must hold SizeOfBinderNodeDebugInfo bytes.
func (b *BinderNodeDebugInfo) UnmarshalBytes(src []byte) []byte {
	b.Ptr = hostarch.ByteOrder.Uint64(src[0:])
	b.Cookie = hostarch.ByteOrder.Uint64(src[8:])
	b.HasStrongRef = hostarch.ByteOrder.Uint32(src[16:])
	b.HasWeakRef = hostarch.ByteOrder.Uint32(src[20:])
	return src[SizeOfBinderNodeDebugInfo:]
}

// SizeOfBinderNodeInfoForRef is sizeof(struct binder_node_info_for_ref).
const SizeOfBinderNodeInfoForRef = 24

// BinderNodeInfoForRef is struct binder_node_info_for_ref.
type BinderNodeInfoForRef struct {
	Handle      uint32
	StrongCount uint32
	WeakCount   uint32
	Reserved1   uint32
	Reserved2   uint32
	Reserved3   uint32
}

// SizeBytes returns the marshalled size of b.
func (b *BinderNodeInfoForRef) SizeBytes() int { return SizeOfBinderNodeInfoForRef }

// MarshalBytes writes b to dst, which must hold SizeOfBinderNodeInfoForRef bytes.
func (b *BinderNodeInfoForRef) MarshalBytes(dst []byte) []byte {
	hostarch.ByteOrder.PutUint32(dst[0:], b.Handle)
	hostarch.ByteOrder.PutUint32(dst[4:], b.StrongCount)
	hostarch.ByteOrder.PutUint32(dst[8:], b.WeakCount)
	hostarch.ByteOrder.PutUint32(dst[12:], b.Reserved1)
	hostarch.ByteOrder.PutUint32(dst[16:], b.Reserved2)
	hostarch.ByteOrder.PutUint32(dst[20:], b.Reserved3)
	return dst[SizeOfBinderNodeInfoForRef:]
}

// UnmarshalBytes reads b from src, which must hold SizeOfBinderNodeInfoForRef bytes.
func (b *BinderNodeInfoForRef) UnmarshalBytes(src []byte) []byte {
	b.Handle = hostarch.ByteOrder.Uint32(src[0:])
	b.StrongCount = hostarch.ByteOrder.Uint32(src[4:])
	b.WeakCount = hostarch.ByteOrder.Uint32(src[8:])
	b.Reserved1 = hostarch.ByteOrder.Uint32(src[12:])
	b.Reserved2 = hostarch.ByteOrder.Uint32(src[16:])
	b.Reserved3 = hostarch.ByteOrder.Uint32(src[20:])
	return src[SizeOfBinderNodeInfoForRef:]
}

// SizeOfBinderFreezeInfo is sizeof(struct binder_freeze_info).
const SizeOfBinderFreezeInfo = 12

// BinderFreezeInfo is struct binder_freeze_info.
type BinderFreezeInfo struct {
	PID       uint32
	Enable    uint32
	TimeoutMS uint32
}

// SizeBytes returns the marshalled size of b.
func (b *BinderFreezeInfo) SizeBytes() int { return SizeOfBinderFreezeInfo }

// MarshalBytes writes b to dst, which must hold SizeOfBinderFreezeInfo bytes.
func (b *BinderFreezeInfo) MarshalBytes(dst []byte) []byte {
	hostarch.ByteOrder.PutUint32(dst[0:], b.PID)
	hostarch.ByteOrder.PutUint32(dst[4:], b.Enable)
	hostarch.ByteOrder.PutUint32(dst[8:], b.TimeoutMS)
	return dst[SizeOfBinderFreezeInfo:]
}

// UnmarshalBytes reads b from src, which must hold SizeOfBinderFreezeInfo bytes.
func (b *BinderFreezeInfo) UnmarshalBytes(src []byte) []byte {
	b.PID = hostarch.ByteOrder.Uint32(src[0:])
	b.Enable = hostarch.ByteOrder.Uint32(src[4:])
	b.TimeoutMS = hostarch.ByteOrder.Uint32(src[8:])
	return src[SizeOfBinderFreezeInfo:]
}

// SizeOfBinderFrozenStatusInfo is sizeof(struct binder_frozen_status_info).
const SizeOfBinderFrozenStatusInfo = 12

// BinderFrozenStatusInfo is struct binder_frozen_status_info.
type BinderFrozenStatusInfo struct {
	PID       uint32
	SyncRecv  uint32
	AsyncRecv uint32
}

// SizeBytes returns the marshalled size of b.
func (b *BinderFrozenStatusInfo) SizeBytes() int { return SizeOfBinderFrozenStatusInfo }

// MarshalBytes writes b to dst, which must hold SizeOfBinderFrozenStatusInfo bytes.
func (b *BinderFrozenStatusInfo) MarshalBytes(dst []byte) []byte {
	hostarch.ByteOrder.PutUint32(dst[0:], b.PID)
	hostarch.ByteOrder.PutUint32(dst[4:], b.SyncRecv)
	hostarch.ByteOrder.PutUint32(dst[8:], b.AsyncRecv)
	return dst[SizeOfBinderFrozenStatusInfo:]
}

// UnmarshalBytes reads b from src, which must hold SizeOfBinderFrozenStatusInfo bytes.
func (b *BinderFrozenStatusInfo) UnmarshalBytes(src []byte) []byte {
	b.PID = hostarch.ByteOrder.Uint32(src[0:])
	b.SyncRecv = hostarch.ByteOrder.Uint32(src[4:])
	b.AsyncRecv = hostarch.ByteOrder.Uint32(src[8:])
	return src[SizeOfBinderFrozenStatusInfo:]
}

// SizeOfBinderFrozenStateInfo is sizeof(struct binder_frozen_state_info).
const SizeOfBinderFrozenStateInfo = 16

// BinderFrozenStateInfo is struct binder_frozen_state_info.
type BinderFrozenStateInfo struct {
	Cookie   uint64
	IsFrozen uint32
	Reserved uint32
}

// SizeBytes returns the marshalled size of b.
func (b *BinderFrozenStateInfo) SizeBytes() int { return SizeOfBinderFrozenStateInfo }

// MarshalBytes writes b to dst, which must hold SizeOfBinderFrozenStateInfo bytes.
func (b *BinderFrozenStateInfo) MarshalBytes(dst []byte) []byte {
	hostarch.ByteOrder.PutUint64(dst[0:], b.Cookie)
	hostarch.ByteOrder.PutUint32(dst[8:], b.IsFrozen)
	hostarch.ByteOrder.PutUint32(dst[12:], b.Reserved)
	return dst[SizeOfBinderFrozenStateInfo:]
}

// UnmarshalBytes reads b from src, which must hold SizeOfBinderFrozenStateInfo bytes.
func (b *BinderFrozenStateInfo) UnmarshalBytes(src []byte) []byte {
	b.Cookie = hostarch.ByteOrder.Uint64(src[0:])
	b.IsFrozen = hostarch.ByteOrder.Uint32(src[8:])
	b.Reserved = hostarch.ByteOrder.Uint32(src[12:])
	return src[SizeOfBinderFrozenStateInfo:]
}

// SizeOfBinderExtendedError is sizeof(struct binder_extended_error).
const SizeOfBinderExtendedError = 12

// BinderExtendedError is struct binder_extended_error.
type BinderExtendedError struct {
	ID      uint32
	Command uint32
	Param   int32
}

// SizeBytes returns the marshalled size of b.
func (b *BinderExtendedError) SizeBytes() int { return SizeOfBinderExtendedError }

// MarshalBytes writes b to dst, which must hold SizeOfBinderExtendedError bytes.
func (b *BinderExtendedError) MarshalBytes(dst []byte) []byte {
	hostarch.ByteOrder.PutUint32(dst[0:], b.ID)
	hostarch.ByteOrder.PutUint32(dst[4:], b.Command)
	hostarch.ByteOrder.PutUint32(dst[8:], uint32(b.Param))
	return dst[SizeOfBinderExtendedError:]
}

// UnmarshalBytes reads b from src, which must hold SizeOfBinderExtendedError bytes.
func (b *BinderExtendedError) UnmarshalBytes(src []byte) []byte {
	b.ID = hostarch.ByteOrder.Uint32(src[0:])
	b.Command = hostarch.ByteOrder.Uint32(src[4:])
	b.Param = int32(hostarch.ByteOrder.Uint32(src[8:]))
	return src[SizeOfBinderExtendedError:]
}

// SizeOfBinderTransactionData is sizeof(struct binder_transaction_data).
const SizeOfBinderTransactionData = 64

// BinderTransactionData is struct binder_transaction_data.
type BinderTransactionData struct {
	Target      uint64 // union: handle (low 32 bits) for BC_*, ptr for BR_*
	Cookie      uint64
	Code        uint32
	Flags       uint32
	SenderPID   int32
	SenderEUID  uint32
	DataSize    uint64
	OffsetsSize uint64
	DataBuffer  uint64 // data.ptr.buffer
	DataOffsets uint64 // data.ptr.offsets
}

// SizeBytes returns the marshalled size of b.
func (b *BinderTransactionData) SizeBytes() int { return SizeOfBinderTransactionData }

// MarshalBytes writes b to dst, which must hold SizeOfBinderTransactionData bytes.
func (b *BinderTransactionData) MarshalBytes(dst []byte) []byte {
	hostarch.ByteOrder.PutUint64(dst[0:], b.Target)
	hostarch.ByteOrder.PutUint64(dst[8:], b.Cookie)
	hostarch.ByteOrder.PutUint32(dst[16:], b.Code)
	hostarch.ByteOrder.PutUint32(dst[20:], b.Flags)
	hostarch.ByteOrder.PutUint32(dst[24:], uint32(b.SenderPID))
	hostarch.ByteOrder.PutUint32(dst[28:], b.SenderEUID)
	hostarch.ByteOrder.PutUint64(dst[32:], b.DataSize)
	hostarch.ByteOrder.PutUint64(dst[40:], b.OffsetsSize)
	hostarch.ByteOrder.PutUint64(dst[48:], b.DataBuffer)
	hostarch.ByteOrder.PutUint64(dst[56:], b.DataOffsets)
	return dst[SizeOfBinderTransactionData:]
}

// UnmarshalBytes reads b from src, which must hold SizeOfBinderTransactionData bytes.
func (b *BinderTransactionData) UnmarshalBytes(src []byte) []byte {
	b.Target = hostarch.ByteOrder.Uint64(src[0:])
	b.Cookie = hostarch.ByteOrder.Uint64(src[8:])
	b.Code = hostarch.ByteOrder.Uint32(src[16:])
	b.Flags = hostarch.ByteOrder.Uint32(src[20:])
	b.SenderPID = int32(hostarch.ByteOrder.Uint32(src[24:]))
	b.SenderEUID = hostarch.ByteOrder.Uint32(src[28:])
	b.DataSize = hostarch.ByteOrder.Uint64(src[32:])
	b.OffsetsSize = hostarch.ByteOrder.Uint64(src[40:])
	b.DataBuffer = hostarch.ByteOrder.Uint64(src[48:])
	b.DataOffsets = hostarch.ByteOrder.Uint64(src[56:])
	return src[SizeOfBinderTransactionData:]
}

// SizeOfBinderPtrCookie is sizeof(struct binder_ptr_cookie).
const SizeOfBinderPtrCookie = 16

// BinderPtrCookie is struct binder_ptr_cookie.
type BinderPtrCookie struct {
	Ptr    uint64
	Cookie uint64
}

// SizeBytes returns the marshalled size of b.
func (b *BinderPtrCookie) SizeBytes() int { return SizeOfBinderPtrCookie }

// MarshalBytes writes b to dst, which must hold SizeOfBinderPtrCookie bytes.
func (b *BinderPtrCookie) MarshalBytes(dst []byte) []byte {
	hostarch.ByteOrder.PutUint64(dst[0:], b.Ptr)
	hostarch.ByteOrder.PutUint64(dst[8:], b.Cookie)
	return dst[SizeOfBinderPtrCookie:]
}

// UnmarshalBytes reads b from src, which must hold SizeOfBinderPtrCookie bytes.
func (b *BinderPtrCookie) UnmarshalBytes(src []byte) []byte {
	b.Ptr = hostarch.ByteOrder.Uint64(src[0:])
	b.Cookie = hostarch.ByteOrder.Uint64(src[8:])
	return src[SizeOfBinderPtrCookie:]
}

// SizeOfBinderHandleCookie is sizeof(struct binder_handle_cookie (packed)).
const SizeOfBinderHandleCookie = 12

// BinderHandleCookie is struct binder_handle_cookie (packed).
type BinderHandleCookie struct {
	Handle uint32
	Cookie uint64
}

// SizeBytes returns the marshalled size of b.
func (b *BinderHandleCookie) SizeBytes() int { return SizeOfBinderHandleCookie }

// MarshalBytes writes b to dst, which must hold SizeOfBinderHandleCookie bytes.
func (b *BinderHandleCookie) MarshalBytes(dst []byte) []byte {
	hostarch.ByteOrder.PutUint32(dst[0:], b.Handle)
	hostarch.ByteOrder.PutUint64(dst[4:], b.Cookie)
	return dst[SizeOfBinderHandleCookie:]
}

// UnmarshalBytes reads b from src, which must hold SizeOfBinderHandleCookie bytes.
func (b *BinderHandleCookie) UnmarshalBytes(src []byte) []byte {
	b.Handle = hostarch.ByteOrder.Uint32(src[0:])
	b.Cookie = hostarch.ByteOrder.Uint64(src[4:])
	return src[SizeOfBinderHandleCookie:]
}

// SizeOfBinderPriDesc is sizeof(struct binder_pri_desc).
const SizeOfBinderPriDesc = 8

// BinderPriDesc is struct binder_pri_desc.
type BinderPriDesc struct {
	Priority int32
	Desc     uint32
}

// SizeBytes returns the marshalled size of b.
func (b *BinderPriDesc) SizeBytes() int { return SizeOfBinderPriDesc }

// MarshalBytes writes b to dst, which must hold SizeOfBinderPriDesc bytes.
func (b *BinderPriDesc) MarshalBytes(dst []byte) []byte {
	hostarch.ByteOrder.PutUint32(dst[0:], uint32(b.Priority))
	hostarch.ByteOrder.PutUint32(dst[4:], b.Desc)
	return dst[SizeOfBinderPriDesc:]
}

// UnmarshalBytes reads b from src, which must hold SizeOfBinderPriDesc bytes.
func (b *BinderPriDesc) UnmarshalBytes(src []byte) []byte {
	b.Priority = int32(hostarch.ByteOrder.Uint32(src[0:]))
	b.Desc = hostarch.ByteOrder.Uint32(src[4:])
	return src[SizeOfBinderPriDesc:]
}

// SizeOfBinderPriPtrCookie is sizeof(struct binder_pri_ptr_cookie).
const SizeOfBinderPriPtrCookie = 24

// BinderPriPtrCookie is struct binder_pri_ptr_cookie.
type BinderPriPtrCookie struct {
	Priority int32
	Pad      uint32 // padding
	Ptr      uint64
	Cookie   uint64
}

// SizeBytes returns the marshalled size of b.
func (b *BinderPriPtrCookie) SizeBytes() int { return SizeOfBinderPriPtrCookie }

// MarshalBytes writes b to dst, which must hold SizeOfBinderPriPtrCookie bytes.
func (b *BinderPriPtrCookie) MarshalBytes(dst []byte) []byte {
	hostarch.ByteOrder.PutUint32(dst[0:], uint32(b.Priority))
	hostarch.ByteOrder.PutUint32(dst[4:], 0)
	hostarch.ByteOrder.PutUint64(dst[8:], b.Ptr)
	hostarch.ByteOrder.PutUint64(dst[16:], b.Cookie)
	return dst[SizeOfBinderPriPtrCookie:]
}

// UnmarshalBytes reads b from src, which must hold SizeOfBinderPriPtrCookie bytes.
func (b *BinderPriPtrCookie) UnmarshalBytes(src []byte) []byte {
	b.Priority = int32(hostarch.ByteOrder.Uint32(src[0:]))
	b.Pad = hostarch.ByteOrder.Uint32(src[4:])
	b.Ptr = hostarch.ByteOrder.Uint64(src[8:])
	b.Cookie = hostarch.ByteOrder.Uint64(src[16:])
	return src[SizeOfBinderPriPtrCookie:]
}

// SizeOfBinderTransactionDataSecctx is sizeof(struct binder_transaction_data_secctx).
const SizeOfBinderTransactionDataSecctx = SizeOfBinderTransactionData + 8

// BinderTransactionDataSecctx is struct binder_transaction_data_secctx.
type BinderTransactionDataSecctx struct {
	TransactionData BinderTransactionData
	Secctx          uint64
}

// SizeBytes returns the marshalled size of b.
func (b *BinderTransactionDataSecctx) SizeBytes() int { return SizeOfBinderTransactionDataSecctx }

// MarshalBytes writes b to dst, which must hold SizeOfBinderTransactionDataSecctx bytes.
func (b *BinderTransactionDataSecctx) MarshalBytes(dst []byte) []byte {
	dst = b.TransactionData.MarshalBytes(dst)
	hostarch.ByteOrder.PutUint64(dst, b.Secctx)
	return dst[8:]
}

// UnmarshalBytes reads b from src, which must hold SizeOfBinderTransactionDataSecctx bytes.
func (b *BinderTransactionDataSecctx) UnmarshalBytes(src []byte) []byte {
	src = b.TransactionData.UnmarshalBytes(src)
	b.Secctx = hostarch.ByteOrder.Uint64(src)
	return src[8:]
}

// SizeOfBinderTransactionDataSg is sizeof(struct binder_transaction_data_sg).
const SizeOfBinderTransactionDataSg = SizeOfBinderTransactionData + 8

// BinderTransactionDataSg is struct binder_transaction_data_sg.
type BinderTransactionDataSg struct {
	TransactionData BinderTransactionData
	BuffersSize     uint64
}

// SizeBytes returns the marshalled size of b.
func (b *BinderTransactionDataSg) SizeBytes() int { return SizeOfBinderTransactionDataSg }

// MarshalBytes writes b to dst, which must hold SizeOfBinderTransactionDataSg bytes.
func (b *BinderTransactionDataSg) MarshalBytes(dst []byte) []byte {
	dst = b.TransactionData.MarshalBytes(dst)
	hostarch.ByteOrder.PutUint64(dst, b.BuffersSize)
	return dst[8:]
}

// UnmarshalBytes reads b from src, which must hold SizeOfBinderTransactionDataSg bytes.
func (b *BinderTransactionDataSg) UnmarshalBytes(src []byte) []byte {
	src = b.TransactionData.UnmarshalBytes(src)
	b.BuffersSize = hostarch.ByteOrder.Uint64(src)
	return src[8:]
}
