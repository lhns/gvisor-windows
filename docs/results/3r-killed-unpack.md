# 3r: A pull killed mid-unpack, and image removal with directory symlinks

Verdict: __VERDICT__

Nodes: `fs-layer-missing-files`, `fs-unlink-directory-symlink`. Branch `defects-2` (tests only; the code fix is 890c3afb7 from the junction work, merged into `windows` with 41b4a33e2).

## The kill matrix

Workload `layerkill` in podman-portable (`ci/workloads/layerkill/run.ps1`, dispatch-only `workloads -f workloads=layerkill`). For each kill point it:
1. removes the images;
2. starts `podman pull`;
3. kills runsc.exe, either at a fixed time or once the store's `layers.json` holds k layer records (plus a delay), as Windows does to an engine that runs out of memory;
4. restarts the engine;
5. runs the image, which pulls what is missing and reuses every layer the store counts as complete.

It compares two things against a clean pull: every path in the container, with the size of each regular file, and the number of entries in each layer's diff folder on Windows. The store's `layers.json` at each kill is kept.

__MATRIX__

## Found on the way: the engine did not start after removing a Debian image

The first runs with a working harness (podman-portable workloads run 47115906513, pin 4fc00e2f4, all three modes) never got past the first restart. The engine started over and over, with 2028 log files in one job. Each start stopped with:

```
configure storage: overlay: recover stale temp dirs: error removing stale temp dir:
openfdat /var/lib/containers/storage/overlay/tempdirs/temp-dir-1991420330/1-54ae9782…/diff/usr/share/doc/libgcc-s1: is a directory
```

- **The cause:** `/usr/share/doc/libgcc-s1` in python:3.12-slim is a relative link to the sibling directory `gcc-12-base`. winhost makes such a link a native NTFS symlink with the directory flag, because its target is a directory.
- **The failing call:** `unlink(2)` on it reached `winhost.Unlink`, which opened the entry with `FILE_NON_DIRECTORY_FILE`. NTFS refused, since a directory symlink carries the directory attribute, and the guest got EISDIR.
- **How the store broke:** Podman removes an image layer by moving it into `overlay/tempdirs` and then calling `os.RemoveAll`. The removal failed on the link and left the temp dir behind. Every later engine start then refused the store while recovering stale temp dirs.
- **No kill is needed:** `podman rmi` of such an image followed by an engine stop and start is enough.

The `windows` branch already has the fix: 890c3afb7 opens the entry without the file-only option and deletes it if it is a link. It came with the junction work, merged with 41b4a33e2 on 2026-12-03, but no test covered this case. This branch adds tests that fail without it:
- `winhost` `TestUnlinkDirectorySymlink`: unlink of a directory symlink removes the link and keeps the directory. unlink of a real directory is still EISDIR.
- `gofer` `TestVFSRemoveTreeWithDirectorySymlink`, with and without the watched cache: the guest removes a tree holding such a link. Opening the link with `O_DIRECTORY|O_NOFOLLOW`, which `os.RemoveAll` does with an entry it could not unlink, gives ELOOP.

Red: windows-fs run 47128943949, on 4193bd973 without the fix. Both tests failed with `is a directory`, as admin and as a standard user. Green: run 47131052197 with this branch's own version of the fix, and __GREEN__ on the rebased branch with upstream's.

The engine log reported the open with `O_DIRECTORY|O_NOFOLLOW` failing with EISDIR too. In the test that open gives ELOOP, so where the second EISDIR came from in the engine was not traced. It is moot once the unlink succeeds.

In podman-portable, layerkill now checks `restart-after-image-removal`: the engine must start again after the images are removed. Red: run 47115906513 (pin 4fc00e2f4). Green: __PPGREEN__.

## Does it explain the dev VM's missing files?

Not shown. The dev VM's broken layers were Alpine's. __ALPINE__ A store whose layer removal fails halfway could keep a layer record whose files are partly gone: an older c/storage removed the layer folder in place, and `os.RemoveAll` deletes every other entry before it reports the one it could not remove. That would fit, but it was not reproduced.
