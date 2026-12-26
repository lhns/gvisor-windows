# 0078. Loop devices and a read-only ext4 in the Sentry, for APEX activation

- Status: Proposed (2026-12-26; route chosen by the owner, 2026-12-26; part of ADR 0077's milestone 0)
- Date: 2026-12-26

## Context
- **Android activates its runtime from images.** apexd loop-mounts each APEX payload (an ext4 image inside `/system/apex/*.apex`) at `/apex/<name>@<version>` and binds it at `/apex/<name>`; the linker, bionic and ART live there, so no dynamic Android binary runs before activation. redroid 15 natively: 33 APEXes, 36 ext4 loop mounts, through `/dev/loop-control` (LOOP_CTL_GET_FREE, LOOP_CTL_ADD), `/dev/block/loopN` (LOOP_CONFIGURE, LOOP_GET_STATUS64 on unbound devices: ENXIO) and nodes apexd makes itself (mknod 7:N); apexd tries dm-verity and, with no device-mapper, mounts the loop device directly (binder-census strace, run 51879571043). Android 15's apexd has no flattened path.
- **Probe numbers** (tree runsc, redroid 15, CI-only stubs; run 51930856173): with the image as shipped, apexd-bootstrap exits 1 and every dynamic binary fails to exec (status 127, 0 Android services run). With the payloads unpacked into the image and a stub apexd binding them, the same boot runs every service until it needs binder (about 4,000 execs). Unpacking takes 4 s and grows the image from 1.67 to 2.06 GB.
- **The Sentry has neither piece.** No block devices beyond registration in VFS, no loop driver, no ext filesystem. Upstream gVisor had a read-only ext2/3/4 driver on `io.ReaderAt` (`pkg/sentry/fsimpl/ext`, about 4,200 lines and 1,900 of tests, with disk images as fixtures), removed in 24487496a3 (2021, "We opted to move forward with FUSE instead"); it is in this tree's history under the same licence. It reads extents and block maps, flex_bg, 32- and 64-bit group descriptors, old and new dirents; it ignores checksums and refuses writes.

## Decision (owner, 2026-12-26: images run unmodified)
- **Loop devices.** `/dev/loop-control` (misc 10:237) and loop block devices (major 7), registered on demand: LOOP_CTL_GET_FREE, LOOP_CTL_ADD, LOOP_CTL_REMOVE; on a loop device LOOP_CONFIGURE, LOOP_SET_FD, LOOP_CLR_FD, LOOP_SET_STATUS64, LOOP_GET_STATUS64 (ENXIO when unbound), BLKGETSIZE64, BLKSSZGET, BLKFLSBUF as no-op. The backing is a guest file description (the APEX file in the image, through the gofer or overlay), read with `pread`. Read-only only: every loop device behaves as LO_FLAGS_READ_ONLY (apexd asks for that); writable loop devices stay out. AUTOCLEAR on last close. `/sys/block/loopN` with the attributes apexd reads and writes (`queue/read_ahead_kb`, `loop/backing_file`, `size`).
- **Read-only ext4.** Restore `pkg/sentry/fsimpl/ext` from 24487496a3^ and port it to the current VFS APIs; the device is the loop device's backing reader at its offset and size limit. Mounting `ext4` (also `ext2`, `ext3`) with a block-device source resolves the source path to a loop device in this Sentry; any other source fails as today (ENODEV for the type is replaced by ENOTBLK/EINVAL as on Linux). Read-only mounts only (EROFS for rw, as for a read-only block device). Page cache through the memory file like other Sentry filesystems, so ART and the linker can map files.
- **No device-mapper.** `/dev/device-mapper` stays absent: apexd's verity setup fails and it mounts the loop device directly, as on the runner (verified natively). Payload integrity then rests on the image, as for every other file of the container image.
- **Opt-in with the binder switch?** No: loop devices and ext4 are general Linux features (and useful without Android); they are on by default like other devices, but only reachable by a task with CAP_SYS_ADMIN (loop configuration and mount), as on Linux.
- **Platform-independent**, gated on the Linux engine first, then the three Windows modes (the backing reads go through the same file paths as every other guest read).

## Plan and size
- ext driver restored and ported, with its old unit tests and image fixtures, plus fixtures for the features APEX payloads use (census of `dumpe2fs -h` over redroid's payloads in the probe): about 4,500 lines and 2,000 of tests. Medium to large.
- Loop driver, block-device mount resolution, sysfs entries: about 1,000 lines and 800 of tests (syscall tests: loop ioctls against Linux; mount a small ext4 image through a loop device and compare a tree walk natively and under runsc). Medium.
- Gate: redroid 15 under tree runsc activates all 33 APEXes unmodified (apexd-bootstrap and apexd exit 0, `/apex/apex-info-list.xml` lists them), equal to the flattened-image probe.

## Consequences
- redroid (and other Android images) run unmodified; no image rewriting in podman-portable.
- Two new kernel-side subsystems in the Sentry (a block layer of one driver and a filesystem parser of untrusted images). The ext parser reads guest-supplied images: it must bound every on-disk offset and count; the old driver's tests are a start, a fuzz target over `disklayout` is added.
- Writes, journals, and ext4 features beyond the payload census stay unsupported; a later need for writable images reopens this.
