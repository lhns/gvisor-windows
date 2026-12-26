#!/usr/bin/env bash
# Builds the ext4 images of ext4_loop_mount.c into OUTDIR (run on the host by
# run.sh): ext4.img, ext4_off.img (the image at 1 MiB inside a larger file, with
# garbage after it) and ext4.expected, the canonical listing of the source tree
# (the C case prints the same listing from the mounted image and diffs).
# Features follow the redroid 15 APEX payloads (ADR 0078): ext_attr dir_index
# filetype extent sparse_super large_file huge_file uninit_bg dir_nlink
# extra_isize, no journal, flex_bg, 64bit or metadata_csum.
set -euo pipefail
OUT=$(realpath -m "$1"); mkdir -p "$OUT"
W=$(mktemp -d); T=$W/tree
sudo bash -s "$T" <<'SH'
set -euo pipefail
T=$1
mkdir -p "$T/dir/sub/deep" "$T/empty" "$T/many"
echo "hello" > "$T/file.txt"
printf 'x' > "$T/one"
: > "$T/zero"
printf '#!/bin/sh\necho hi\n' > "$T/dir/run.sh"; chmod 0755 "$T/dir/run.sh"
printf 'suid' > "$T/dir/suid"; chmod 4755 "$T/dir/suid"
printf 'secret' > "$T/dir/private"; chmod 0600 "$T/dir/private"
printf 'owned' > "$T/dir/sub/owned"; chown 1000:2000 "$T/dir/sub/owned"
printf 'deep' > "$T/dir/sub/deep/leaf"
ln -s file.txt "$T/fastlink"
ln -s "$(printf 'a/%.0s' $(seq 1 40))target" "$T/slowlink"
ln -s /dev/null "$T/dir/abs"
ln "$T/file.txt" "$T/hard1"; ln "$T/file.txt" "$T/dir/hard2"
mkfifo "$T/fifo"; mknod "$T/chr" c 1 3; mknod "$T/blk" b 7 5
python3 - "$T" <<'PY'
import os, sys
T = sys.argv[1]
def w(p, b): open(os.path.join(T, p), "wb").write(b)
w("big", os.urandom(4 << 20))
with open(os.path.join(T, "hole"), "wb") as f:      # leading, middle, trailing holes
    f.seek(1 << 20); f.write(b"mid" * 1000); f.seek(3 << 20); f.truncate(5 << 20)
with open(os.path.join(T, "frag"), "wb") as f:      # 12 extents: an extent tree of depth 1
    for i in range(12):
        f.seek(i << 20); f.write(os.urandom(4096))
for i in range(400):                                # more than one directory block
    w("many/file_with_a_longish_name_%04d" % i, b"%d" % i)
w("dir/" + "n" * 255, b"longname")
PY
SH
IMGSZ=$((40 * 1024 * 1024))
truncate -s $IMGSZ "$W/ext4.img"
sudo mkfs.ext4 -q -F -b 4096 -g 4096 -I 256 -L parity \
  -O '^has_journal,^resize_inode,^64bit,^flex_bg,^metadata_csum,^orphan_file,^metadata_csum_seed,uninit_bg' \
  -E root_owner=0:0,lazy_itable_init=0 -d "$T" "$W/ext4.img"
sudo e2fsck -fyD "$W/ext4.img" >/dev/null || [ $? -le 1 ]   # index the large directory
sudo dumpe2fs -h "$W/ext4.img" 2>/dev/null | grep -i 'features' || true
# The image at an offset inside a larger file, garbage after it.
{ head -c 1048576 /dev/urandom; cat "$W/ext4.img"; head -c 1048576 /dev/urandom; } > "$W/ext4_off.img"
sudo python3 - "$T" > "$W/ext4.expected" <<'PY'
import os, sys, zlib, stat
T = sys.argv[1]
ents = []
def walk(p, rel):
    for n in sorted(os.listdir(p)):
        q = os.path.join(p, n); r = rel + "/" + n
        ents.append((r, q))
        if stat.S_ISDIR(os.lstat(q).st_mode): walk(q, r)
walk(T, "")
links = {}
for r, q in ents:
    st = os.lstat(q)
    if not stat.S_ISDIR(st.st_mode): links[st.st_ino] = links.get(st.st_ino, 0) + 1
out = ["/\td\t-\t-\t-\t-\t-"]
for r, q in ents:
    st = os.lstat(q); m = st.st_mode
    if stat.S_ISDIR(m):
        t = "d"; size = "-"; extra = "-"
        nl = 2 + sum(1 for r2, q2 in ents if os.path.dirname(r2) == r and stat.S_ISDIR(os.lstat(q2).st_mode))
    else:
        nl = links[st.st_ino]; size = str(st.st_size); extra = "-"
        if stat.S_ISREG(m):
            t = "f"; extra = "%08x" % (zlib.crc32(open(q, "rb").read()) & 0xffffffff)
        elif stat.S_ISLNK(m): t = "l"; extra = os.readlink(q)
        elif stat.S_ISCHR(m): t = "c"; extra = "%d:%d" % (os.major(st.st_rdev), os.minor(st.st_rdev))
        elif stat.S_ISBLK(m): t = "b"; extra = "%d:%d" % (os.major(st.st_rdev), os.minor(st.st_rdev))
        elif stat.S_ISFIFO(m): t = "p"
        else: continue
    out.append("%s\t%s\t%04o\t%s\t%d\t%d:%d\t%s" % (r, t, m & 0o7777, size, nl, st.st_uid, st.st_gid, extra))
out.sort(key=lambda l: l.split("\t")[0].encode())
print("\n".join(out))
PY
cp "$W/ext4.img" "$W/ext4_off.img" "$W/ext4.expected" "$OUT/"
sudo rm -rf "$W"
