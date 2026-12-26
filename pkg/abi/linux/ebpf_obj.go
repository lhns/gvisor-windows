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

// Constants for the eBPF object commands, from include/uapi/linux/bpf.h,
// include/uapi/linux/magic.h and kernel/bpf/syscall.c at Linux a79543c1.
const (
	// BPF_FS_MAGIC is the statfs f_type of bpffs.
	BPF_FS_MAGIC = 0xcafe4a11

	// BPF_TAG_SIZE is the size of a program tag.
	BPF_TAG_SIZE = 8

	// BPF_OBJ_FLAG_MASK is the access bits of file_flags (BPF_OBJ_GET).
	BPF_OBJ_FLAG_MASK = BPF_F_RDONLY | BPF_F_WRONLY

	// BPF_COMMON_ATTRS marks a bpf(2) command that carries the common attrs
	// (struct bpf_common_attr); it is not supported.
	BPF_COMMON_ATTRS = 1 << 16
)
