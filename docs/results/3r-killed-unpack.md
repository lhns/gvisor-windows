# 3r: A pull killed mid-unpack, and image removal with directory symlinks

Verdict: a pull killed mid-unpack did not leave a layer that the store counts as complete but that lacks files. On the current build that held at 396 kill points in all three modes. On podman-portable v0.5.0 (2026-11-29) it held at the 44 points it could test (nginx:alpine; its python points could not restart, see below). Which build unpacked the dev VM's layer is not known; v0.4.0 and older were not run. So the dev VM's broken Alpine layers are not explained. Node `fs-layer-missing-files` is closed as not reproduced, and its check is kept as workload `layerkill`.

The matrix found a different bug. Removing an image whose layers hold links to directories (Debian's `/usr/share/doc/<pkg>` links) failed on those links, and every later engine start then refused the store. `windows` has had the fix since the isolation merge 41b4a33e2 of 2026-12-03 (890c3afb7, from the junction work), but had no test for it; this branch adds them. The released podman-portable v0.6.0 (pin 4fc00e2f4) and v0.5.0 both have the bug: after removing a Debian-based image, their engine does not start again until the store's `overlay/tempdirs` is cleaned by hand. podman-portable main pins 9463a61a1, which has the fix, so the next release carries it. Alpine's layers have no such links, so this bug does not explain the dev VM's layers either.

Nodes: `fs-layer-missing-files`, `fs-unlink-directory-symlink`. Branch `defects-2` (tests only; the code fix is 890c3afb7 from the junction work, merged into `windows` with 41b4a33e2).

## The kill matrix

Workload `layerkill` in podman-portable (`ci/workloads/layerkill/run.ps1`, dispatch-only `workloads -f workloads=layerkill`). For each kill point it:
1. removes the images;
2. starts `podman pull`;
3. kills runsc.exe, either at a fixed time or once the store's `layers.json` holds k layer records (plus a delay), as Windows does to an engine that runs out of memory;
4. restarts the engine;
5. runs the image, which pulls what is missing and reuses every layer the store counts as complete.

It compares two things against a clean pull: every path in the container, with the size of each regular file, and the number of entries in each layer's diff folder on Windows. The store's `layers.json` at each kill is kept.

Images: nginx:alpine (8 layers, 2118 paths) and python:3.12-slim (4 layers, 5566 paths). Per mode there are 22 kill points per image. 11 are keyed to the store (`layer:1` to `layer:8`, some with a delay of 100 to 150 ms), and 11 are times between 1.5 and 6 s, 6 of them random. A pull takes 3 to 16 s.

| run | build | kills | before the pull ended | store held some layers | a layer marked incomplete | image complete after restart | other |
|---|---|---|---|---|---|---|---|
| 47131438891 | gvisor-windows 3fd057005 (this branch's own unlink fix), 3 modes | 132 | 116 | 68 | 12 | 130 | 2: the registry refused the re-pull (429) |
| 47134593449 | gvisor-windows adff1bf0e (`windows`), 3 modes | 132 | 113 | 70 | 15 | 126 | 6: the registry refused the re-pull (429) |
| 47152093593 | gvisor-windows adff1bf0e, final script, 3 modes | 132 | 115 | 70 | 13 | 129 | 3 INFRA: the registry refused the re-pull (429) |
| 47138589745 | podman-portable v0.5.0 (gvisor-windows 09d5132a0), native and rewrite-fxsave | 88 | 44 | 28 | 10 | nginx: 44 of 44 | python: 44 of 44 could not restart (the unlink bug below) |

- **The diff folders:** no layer's diff folder on Windows ever had fewer entries than after a clean pull.
- **After a kill:** Podman deleted the layer that was incomplete at the kill and pulled it again.
- **Why nothing is lost:** writes reach the host when they happen. The store is mounted write-through, and the host keeps a written file in its cache when runsc.exe dies. The layer's "complete" mark is written only after its unpack has returned.
- **Since then:** later runs report a registry refusal as INFRA, not FAIL.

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

Red: windows-fs run 47128943949, on 4193bd973 without the fix. Both tests failed with `is a directory`, as admin and as a standard user. Green: run 47131052197 with this branch's own version of the fix, and 47135742705 on the rebased branch with upstream's.

The engine log reported the open with `O_DIRECTORY|O_NOFOLLOW` failing with EISDIR too. In the test, that open gives ENOTDIR, as on Linux, and `os.RemoveAll` then returns the unlink error. Where the engine's EISDIR came from was not traced; it no longer matters once the unlink succeeds.

In podman-portable, layerkill now checks `restart-after-removing-<image>`: the engine must start again after the image is removed.
- Red: run 47115906513 (pin 4fc00e2f4, no restart at all) and v0.5.0 in run 47138589745 (`runsc exited (exit status 125)` after removing python:3.12-slim).
- Green: runs 47131438891, 47134593449 and 47152093593 (every image, every mode).
- That check first passed by mistake, because the workloads' `Restart-Engine` also returned the launcher's output. It now returns only whether the engine answers.

## Does it explain the dev VM's missing files?

No. The dev VM's broken layers were Alpine's, and the layerkill reference counts 0 directory links in alpine:3.20's layer and in each of nginx:alpine's 8 layers. Only python:3.12-slim's largest layer has them (2). A store whose layer removal fails halfway could keep a layer record whose files are partly gone: an older c/storage removed the layer folder in place, and `os.RemoveAll` deletes every other entry before it reports the one it could not remove. That mechanism would fit a Debian layer, not the Alpine ones. Still open: whether some other interruption, such as a killed `podman rmi` or a killed build, left the dev VM's layers that way.
