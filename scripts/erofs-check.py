#!/usr/bin/env python3
"""Checks an EROFS image built by tgzx against the workspace it was built from.

usage: scripts/erofs-check.py IMAGE WORKSPACE_DIR SCRATCH_DIR [TGZX]

1. fsck.erofs IMAGE (erofs-utils, independent of tgzx).
2. dump.erofs -s: superblock / compression features.
3. fsck.erofs --extract: every path, type, size, content sha256 and symlink target of the
   extracted tree equals the workspace (tree/ + meta.db).
4. tgzx utils unpack (our extractor) into a fresh workspace: mode, uid, gid, rdev, symlink
   target and every xattr (security.selinux, security.capability, ...) of every entry
   equal the build workspace meta.db.
Exit 0 only when all checks pass. SCRATCH_DIR is removed at the end.
"""
import hashlib
import os
import shutil
import sqlite3
import stat
import subprocess
import sys

KIND = {1: "file", 2: "dir", 3: "symlink", 4: "chr", 5: "blk", 6: "fifo", 7: "sock"}


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                return h.hexdigest()
            h.update(b)


def db_entries(db):
    c = sqlite3.connect("file:%s?mode=ro" % db, uri=True)
    e = {r[0]: r[1:] for r in c.execute("select path, kind, mode, uid, gid, target, rdev from entries")}
    x = {}
    for path, name, value in c.execute("select path, name, value from xattrs"):
        x.setdefault(path, {})[name] = bytes(value)
    return e, x


def host_tree(root):
    out = {}
    for d, dirs, files in os.walk(root):
        for n in dirs + files:
            p = os.path.join(d, n)
            rel = os.path.relpath(p, root)
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                out[rel] = ("symlink", os.readlink(p))
            elif stat.S_ISDIR(st.st_mode):
                out[rel] = ("dir", None)
            elif stat.S_ISREG(st.st_mode):
                out[rel] = ("file", (st.st_size, sha(p)))
            else:
                out[rel] = ("other", None)
    return out


def main():
    img, ws, scratch = sys.argv[1:4]
    tgzx = sys.argv[4] if len(sys.argv) > 4 else "tgzx"
    ok = True
    name = os.path.basename(img)
    r = subprocess.run(["fsck.erofs", img], capture_output=True, text=True)
    print("%s: fsck.erofs exit %d %s" % (name, r.returncode, (r.stdout + r.stderr).strip().splitlines()[-1:]))
    ok &= r.returncode == 0
    r = subprocess.run(["dump.erofs", "-s", img], capture_output=True, text=True)
    feats = [l.strip() for l in r.stdout.splitlines() if "eature" in l or "compr_algs" in l or "Filesystem blocks" in l]
    print("%s: dump.erofs %s" % (name, "; ".join(feats)))

    shutil.rmtree(scratch, ignore_errors=True)
    os.makedirs(scratch)
    ext = os.path.join(scratch, "fsck")
    r = subprocess.run(["fsck.erofs", "--extract=" + ext, "--no-preserve", img], capture_output=True, text=True)
    if r.returncode != 0:
        print("%s: fsck.erofs --extract failed: %s" % (name, (r.stdout + r.stderr)[-500:]))
        ok = False
    got = host_tree(ext)
    entries, xattrs = db_entries(os.path.join(ws, "meta.db"))
    tree = os.path.join(ws, "tree")
    want = {}
    for path, (kind, mode, uid, gid, target, rdev) in entries.items():
        if path == "":
            continue
        k = KIND.get(kind, "file")
        if k == "symlink":
            want[path] = ("symlink", target)
        elif k == "dir":
            want[path] = ("dir", None)
        elif k == "file":
            p = os.path.join(tree, path)
            want[path] = ("file", (os.path.getsize(p), sha(p)))
        else:
            want[path] = ("other", None)
    missing = sorted(set(want) - set(got))
    extra = sorted(set(got) - set(want))
    diff = sorted(p for p in set(want) & set(got) if want[p] != got[p])
    files = sum(1 for v in want.values() if v[0] == "file")
    print("%s: content vs workspace: %d entries (%d files), missing %d, extra %d, different %d"
          % (name, len(want), files, len(missing), len(extra), len(diff)))
    for lst, label in ((missing, "missing"), (extra, "extra"), (diff, "different")):
        for p in lst[:10]:
            print("  %s: %s" % (label, p))
    ok &= not (missing or extra or diff)

    ours = os.path.join(scratch, "ours")
    r = subprocess.run([tgzx, "utils", "unpack", img, ours], capture_output=True, text=True)
    if r.returncode != 0:
        print("%s: tgzx utils unpack failed: %s" % (name, (r.stdout + r.stderr)[-500:]))
        ok = False
    else:
        e2, x2 = db_entries(os.path.join(ours, "meta.db"))
        md = sorted(p for p in set(entries) | set(e2) if entries.get(p) != e2.get(p))
        xd = sorted(p for p in set(xattrs) | set(x2) if xattrs.get(p, {}) != x2.get(p, {}))
        ctx = sum(1 for v in xattrs.values() if "security.selinux" in v)
        caps = sum(1 for v in xattrs.values() if "security.capability" in v)
        print("%s: metadata vs workspace (mode/uid/gid/rdev/target): %d entries, %d different;"
              " xattrs: %d paths (%d contexts, %d capabilities), %d different"
              % (name, len(entries), len(md), len(xattrs), ctx, caps, len(xd)))
        for p in md[:10]:
            print("  meta: %r ws=%r img=%r" % (p, entries.get(p), e2.get(p)))
        for p in xd[:10]:
            print("  xattr: %r ws=%r img=%r" % (p, xattrs.get(p), x2.get(p)))
        ok &= not (md or xd)
    shutil.rmtree(scratch, ignore_errors=True)
    print("%s: %s" % (name, "OK" if ok else "FAILED"))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
