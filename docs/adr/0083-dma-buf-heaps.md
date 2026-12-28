# 0083. dma-buf heaps in the Sentry (/dev/dma_heap/system), for Android's media codecs and scrcpy

- Status: Accepted (owner, 2026-12-28: /dev/dma_heap/system exposed only with --binder)
- Date: 2026-12-28
- Relates to: ADR 0077 (milestone 5: display over scrcpy/VNC)

## Context
- Android 15 allocates codec buffers (Codec2 linear and graphic blocks: C2DmaBufAllocator, libdmabufheap
  BufferAllocator) from dma-buf heaps: open /dev/dma_heap/system, DMA_HEAP_IOCTL_ALLOC returns a dma-buf fd, which
  is mmap'ed (MAP_SHARED), synced (DMA_BUF_IOCTL_SYNC), named (DMA_BUF_SET_NAME) and passed over binder. Fallback is
  ION (/dev/ion), absent on current kernels.
- Under tree runsc the node /dev/dma_heap/system exists (char 248:0, from the OCI spec of a --privileged container)
  but has no driver, so every allocation fails: "DMABUFHEAPS: No ion heap of name system exists", Codec2 "cannot
  allocate memory at all", MediaCodec NO_MEMORY (SoundPool sounds, audio decoders), and the AVC encoder's work fails
  (err 14). Natively the runner kernel provides the heap.
- Measured (probe-only display step, run 52188077084, scrcpy 3.1 over adb TCP, which works under runsc): natively
  scrcpy records an 8 s mp4 (59.7 KB); under runsc at both legs the encoder fails ("Pending dequeue output buffer
  request cancelled" after err 14) and no video is produced. adb screencap works on both (68 KB PNG).
  redroid's vendor.vncserver is not running natively either (port 5900 refused), so scrcpy is the display path.
  The encoder's failure is the heap (full logcat after scrcpy, run 52192108200, 6.6.0 leg): in media.swcodec,
  "DMABUFHEAPS: No ion heap of name system exists" twice, then "C2SoftAvcEnc: fetch linear block err = 14", then
  MediaCodec err 14 in scrcpy's process, on each of scrcpy's three retries.

## Options
1. **A dma-buf heap device in the Sentry** following Linux 6.6 drivers/dma-buf/dma-heap.c, heaps/system_heap.c and
   dma-buf.c (the userspace-visible parts): /dev/dma_heap/system (and system-uncached only if Android asks for it),
   DMA_HEAP_IOCTL_ALLOC (len page-rounded, fd_flags O_RDWR|O_CLOEXEC only, heap_flags 0; EINVAL/ENOMEM as Linux),
   returning a dma-buf file: anonymous shared memory (the same memory-file backing as memfd/shmem), mmap shared,
   fixed size (ftruncate refused; lseek SEEK_END gives the size), DMA_BUF_IOCTL_SYNC (validated, a no-op: CPU access
   only), DMA_BUF_SET_NAME (stored, shown in /proc/<pid>/fdinfo as exp_name/name like Linux), anon inode name
   "dmabuf". The device node is created by the Sentry (devtmpfs, dynamic major like Linux's) with the host
   passthrough node of a privileged spec replaced, so it works in any container that asks for it (--android-style
   flag or always, see open question). Cost: none outside the device.
2. **Leave it**: no codecs (no video/audio playback, no scrcpy); M5's display step would fall back to adb screencap
   polling, which is not a display.

## Decision (proposed)
Option 1, test-first (parity cases against the runner's /dev/dma_heap/system natively: alloc sizes and errnos, mmap
sharing across fork and fd passing, sync/name ioctls, fdinfo), then the display probe must record a non-empty scrcpy
video at both legs and SoundPool/vorbis must stop failing with NO_MEMORY.
Open for the owner: expose /dev/dma_heap/system always (as Linux does when the driver is built in) or only with
--binder (Android mode). Proposed: with --binder, as binderfs.

## Consequences
- Android's media stack and scrcpy work; podman-portable's android engine can offer scrcpy display.
- One more device in the Sentry; the dma-buf file type is reusable for later gralloc work.
- Checkpoint: dma-buf fds are memory-file backed and can be saved like memfd; refused until tested, as --binder is.

## Implementation notes (2026-12-28)
- pkg/sentry/devices/dmaheap: registered with --binder on a shared dynamic char major; a privileged spec's host node
  /dev/dma_heap/system is switched to it. dma-buf files are memfd-backed (lazy: ENOMEM is a size check against total
  memory, not an up-front allocation). Linux 6.6 rules kept where native confirmed them: unknown heap ioctl nr is
  EINVAL, a MAP_PRIVATE mapping of more than one page is EINVAL (remap_pfn_range COW rule).
- Not done: fences (DMA_BUF_IOCTL_EXPORT/IMPORT_SYNC_FILE are ENOTTY), system-uncached, the "/dmabuf:<name>" path
  in /proc/pid/maps (memfd-style name instead).
- Gate (probe 52214667841): scrcpy records 59 KB / 11 frames at 4.19.0 and 6.6.0 (native 64 KB / 17 frames);
  MediaCodec NO_MEMORY and the AVC encoder's err 14 are gone; the remaining DMABUFHEAPS lines match native.
