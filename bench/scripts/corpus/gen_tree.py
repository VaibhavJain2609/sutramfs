#!/usr/bin/env python3
"""Deterministic corpus tree generator.
usage: gen_tree.py <root> <nfiles> <ndel> [seed]
Creates <nfiles> files in a deep directory tree, then deletes <ndel> of them.
Only a tree created directly on the image's filesystem can retain deleted
entries from those operations. Contents are a mix of
text-like (compressible) and random (incompressible) bytes, with real file
magic on ~25% of files so signature carving has something to find."""
import os, random, sys
root, nfiles, ndel = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
seed = int(sys.argv[4]) if len(sys.argv) > 4 else 1337
rnd = random.Random(seed)
words = [bytes(rnd.choices(b"abcdefghijklmnopqrstuvwxyz", k=rnd.randint(3, 9))) for _ in range(2000)]
text = b" ".join(rnd.choice(words) for _ in range(300000))[:2_000_000]
rand = random.Random(seed + 1).randbytes(2_000_000)
pool = text + rand  # 4 MB
MAGIC = [(b"\xff\xd8\xff\xe0\x00\x10JFIF\x00", b"\xff\xd9", "jpg"),
         (b"\x89PNG\r\n\x1a\n", b"IEND\xaeB`\x82", "png"),
         (b"%PDF-1.4\n", b"\n%%EOF\n", "pdf"),
         (b"PK\x03\x04\x14\x00\x00\x00", b"PK\x05\x06" + b"\0" * 18, "zip"),
         (b"GIF89a", b"\x00\x3b", "gif")]
def size():
    r = rnd.random()
    if r < .85: return rnd.randint(100, 2048)
    if r < .98: return rnd.randint(2048, 16384)
    return rnd.randint(16384, 65536)
# directory tree: ~ nfiles/50 dirs, depth up to 14
dirs = [root]
for i in range(max(10, nfiles // 50)):
    parent = rnd.choice(dirs[-200:]) if rnd.random() < .6 else rnd.choice(dirs)
    if parent.count(os.sep) - root.count(os.sep) >= 14: parent = root
    d = os.path.join(parent, "d%05d" % i)
    os.mkdir(d); dirs.append(d)
made = []
for i in range(nfiles):
    d = rnd.choice(dirs)
    n = size()
    off = rnd.randrange(0, len(pool) - n - 1)
    body = pool[off:off + n]
    if rnd.random() < .25:
        h, f, ext = rnd.choice(MAGIC)
        body = h + body[:max(0, n - len(h) - len(f))] + f
    else:
        ext = rnd.choice(["txt", "log", "dat", "bin", "db", "xml"])
    p = os.path.join(d, "f%07d.%s" % (i, ext))
    with open(p, "wb") as fh: fh.write(body)
    made.append(p)
for p in rnd.sample(made, ndel): os.unlink(p)
print("files", nfiles, "deleted", ndel, "dirs", len(dirs))
