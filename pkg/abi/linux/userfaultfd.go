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

// userfaultfd(2) uapi, from Linux 6.6 include/uapi/linux/userfaultfd.h (ADR
// 0081). The ioctl argument structs are made of u64 fields; the Sentry decodes
// them by offset.

// userfaultfd(2) flags.
const (
	// UFFD_USER_MODE_ONLY refuses kernel-mode faults, which makes the call
	// unprivileged.
	UFFD_USER_MODE_ONLY = 1
)

// UFFD_API is the API number UFFDIO_API accepts.
const UFFD_API = 0xAA

// UFFD_FEATURE_* bits of uffdio_api.features.
const (
	UFFD_FEATURE_PAGEFAULT_FLAG_WP  = 1 << 0
	UFFD_FEATURE_EVENT_FORK         = 1 << 1
	UFFD_FEATURE_EVENT_REMAP        = 1 << 2
	UFFD_FEATURE_EVENT_REMOVE       = 1 << 3
	UFFD_FEATURE_MISSING_HUGETLBFS  = 1 << 4
	UFFD_FEATURE_MISSING_SHMEM      = 1 << 5
	UFFD_FEATURE_EVENT_UNMAP        = 1 << 6
	UFFD_FEATURE_SIGBUS             = 1 << 7
	UFFD_FEATURE_THREAD_ID          = 1 << 8
	UFFD_FEATURE_MINOR_HUGETLBFS    = 1 << 9
	UFFD_FEATURE_MINOR_SHMEM        = 1 << 10
	UFFD_FEATURE_EXACT_ADDRESS      = 1 << 11
	UFFD_FEATURE_WP_HUGETLBFS_SHMEM = 1 << 12
	UFFD_FEATURE_WP_UNPOPULATED     = 1 << 13
	UFFD_FEATURE_POISON             = 1 << 14
)

// Modes of UFFDIO_REGISTER, UFFDIO_COPY and UFFDIO_ZEROPAGE.
const (
	UFFDIO_REGISTER_MODE_MISSING  = 1 << 0
	UFFDIO_REGISTER_MODE_WP       = 1 << 1
	UFFDIO_REGISTER_MODE_MINOR    = 1 << 2
	UFFDIO_COPY_MODE_DONTWAKE     = 1 << 0
	UFFDIO_COPY_MODE_WP           = 1 << 1
	UFFDIO_ZEROPAGE_MODE_DONTWAKE = 1 << 0
)

// Ioctl numbers (the _UFFDIO_* of the uapi header), also the bit positions in
// the ioctls masks UFFDIO_API and UFFDIO_REGISTER return.
const (
	UFFDIO_NR_REGISTER   = 0x00
	UFFDIO_NR_UNREGISTER = 0x01
	UFFDIO_NR_WAKE       = 0x02
	UFFDIO_NR_COPY       = 0x03
	UFFDIO_NR_ZEROPAGE   = 0x04
	UFFDIO_NR_API        = 0x3F
)

// Sizes of the ioctl argument structs and of struct uffd_msg.
const (
	SizeOfUffdioAPI      = 24
	SizeOfUffdioRange    = 16
	SizeOfUffdioRegister = 32
	SizeOfUffdioCopy     = 40
	SizeOfUffdioZeropage = 32
	SizeOfUffdMsg        = 32
)

// UFFDIO is the ioctl type of a userfaultfd, USERFAULTFD_IOC that of
// /dev/userfaultfd.
const (
	UFFDIO          = 0xAA
	USERFAULTFD_IOC = 0xAA
)

// ioctl request numbers of a userfaultfd and of /dev/userfaultfd.
var (
	UFFDIO_API          = IOWR(UFFDIO, UFFDIO_NR_API, SizeOfUffdioAPI)
	UFFDIO_REGISTER     = IOWR(UFFDIO, UFFDIO_NR_REGISTER, SizeOfUffdioRegister)
	UFFDIO_UNREGISTER   = IOR(UFFDIO, UFFDIO_NR_UNREGISTER, SizeOfUffdioRange)
	UFFDIO_WAKE         = IOR(UFFDIO, UFFDIO_NR_WAKE, SizeOfUffdioRange)
	UFFDIO_COPY         = IOWR(UFFDIO, UFFDIO_NR_COPY, SizeOfUffdioCopy)
	UFFDIO_ZEROPAGE     = IOWR(UFFDIO, UFFDIO_NR_ZEROPAGE, SizeOfUffdioZeropage)
	USERFAULTFD_IOC_NEW = IO(USERFAULTFD_IOC, 0)
)
