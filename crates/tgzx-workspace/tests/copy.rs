//! Workspace clone, copy_into and delete_tree.

use std::collections::BTreeMap;
use tgzx_workspace::{copy_into, Entry, Kind, Workspace};

fn e(path: &str, kind: Kind, mode: u16, gid: u32, ctx: &str) -> Entry {
    let mut xattrs = BTreeMap::new();
    xattrs.insert("security.selinux".to_string(), format!("{ctx}\0").into_bytes());
    Entry { path: path.into(), kind, mode, uid: 0, gid, mtime: 7, mtime_nsec: 9, target: None, rdev: 0, xattrs, source: Some("s".into()) }
}

fn add(w: &mut Workspace, en: Entry, content: &[u8]) {
    let h = w.host_path(&en.path).unwrap();
    match en.kind {
        Kind::Dir => std::fs::create_dir_all(&h).unwrap(),
        Kind::File => std::fs::write(&h, content).unwrap(),
        _ => std::fs::write(&h, b"").unwrap(),
    }
    w.put(&en).unwrap();
}

#[test]
fn copy_into_overwrites_and_keeps_metadata() {
    let t = tempfile::tempdir().unwrap();
    let mut src = Workspace::create(&t.path().join("src")).unwrap();
    add(&mut src, e("system", Kind::Dir, 0o751, 2000, "u:object_r:system_file:s0"), b"");
    add(&mut src, e("system/app", Kind::Dir, 0o755, 0, "u:object_r:system_file:s0"), b"");
    add(&mut src, e("system/app/A.apk", Kind::File, 0o644, 0, "u:object_r:system_file:s0"), b"new");
    let mut l = e("system/lib", Kind::Symlink, 0o777, 0, "u:object_r:system_file:s0");
    l.target = Some("/system/lib64".into());
    add(&mut src, l, b"");

    let mut dst = Workspace::create(&t.path().join("dst")).unwrap();
    add(&mut dst, e("init", Kind::File, 0o750, 0, "u:object_r:init_exec:s0"), b"init");
    add(&mut dst, e("system", Kind::Dir, 0o755, 0, "u:object_r:rootfs:s0"), b"");
    add(&mut dst, e("system/app", Kind::Dir, 0o700, 0, "u:object_r:x:s0"), b"");
    add(&mut dst, e("system/app/A.apk", Kind::File, 0o600, 0, "u:object_r:x:s0"), b"old");
    add(&mut dst, e("system/app/B.apk", Kind::File, 0o644, 0, "u:object_r:x:s0"), b"keep");

    let n = copy_into(&mut dst, "system", &src, "system").unwrap();
    assert_eq!(n, 4);
    let s = dst.get("system").unwrap().unwrap();
    assert_eq!((s.mode, s.gid), (0o751, 2000), "cp -a SRC/. DST applies the root's metadata");
    let a = dst.get("system/app/A.apk").unwrap().unwrap();
    assert_eq!((a.mode, a.mtime, a.mtime_nsec), (0o644, 7, 9));
    assert_eq!(std::fs::read(dst.host_path("system/app/A.apk").unwrap()).unwrap(), b"new");
    assert!(dst.get("system/app/B.apk").unwrap().is_some(), "existing files not in src stay");
    let l = dst.get("system/lib").unwrap().unwrap();
    assert_eq!((l.kind, l.target.as_deref()), (Kind::Symlink, Some("/system/lib64")));
    assert!(dst.host_path("system/lib").unwrap().is_file(), "placeholder");
    assert!(dst.get("init").unwrap().is_some());

    // into a path that does not exist yet (parent exists): created from the src root
    copy_into(&mut dst, "system/new", &src, "system/app").unwrap();
    assert_eq!(dst.get("system/new/A.apk").unwrap().unwrap().mode, 0o644);
}

#[test]
fn clone_is_independent_and_delete_tree_removes_host_files() {
    let t = tempfile::tempdir().unwrap();
    let mut a = Workspace::create(&t.path().join("a")).unwrap();
    add(&mut a, e("d", Kind::Dir, 0o755, 0, "c"), b"");
    add(&mut a, e("d/f", Kind::File, 0o644, 0, "c"), b"x");
    let mut b = a.clone_to(&t.path().join("b")).unwrap();
    assert_eq!(b.get("d/f").unwrap().unwrap().mode, 0o644);
    assert_eq!(std::fs::read(b.host_path("d/f").unwrap()).unwrap(), b"x");
    assert_eq!(b.delete_tree("d").unwrap(), 2);
    assert!(b.get("d").unwrap().is_none() && !b.host_path("d").unwrap().exists());
    assert!(a.get("d/f").unwrap().is_some() && a.host_path("d/f").unwrap().is_file());
    assert_eq!(b.delete_tree("missing").unwrap(), 0);
}

#[cfg(unix)]
fn ino(p: &std::path::Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(p).unwrap().ino()
}

#[cfg(unix)]
#[test]
fn clone_shares_large_binary_files_and_unshare_makes_them_private() {
    use tgzx_workspace::{release, unshare, LINK_MIN};
    let t = tempfile::tempdir().unwrap();
    let mut a = Workspace::create(&t.path().join("a")).unwrap();
    let big = vec![0u8; LINK_MIN as usize];
    add(&mut a, e("big", Kind::File, 0o644, 0, "c"), &big);
    add(&mut a, e("big2", Kind::File, 0o644, 0, "c"), &big);
    add(&mut a, e("text", Kind::File, 0o644, 0, "c"), &vec![b'a'; LINK_MIN as usize]);
    add(&mut a, e("small", Kind::File, 0o644, 0, "c"), b"\0x");
    let b = a.clone_to(&t.path().join("b")).unwrap();
    let (ah, bh) = (a.host_path("big").unwrap(), b.host_path("big").unwrap());
    assert_eq!(ino(&ah), ino(&bh), "large binary file is shared");
    for f in ["text", "small"] {
        let (x, y) = (a.host_path(f).unwrap(), b.host_path(f).unwrap());
        assert_ne!(ino(&x), ino(&y), "{f} is copied");
        std::fs::write(&y, b"changed").unwrap();
        assert_ne!(std::fs::read(&x).unwrap(), b"changed");
    }
    // a shared file refuses writes in place: nothing can change the other workspace silently
    assert!(std::fs::OpenOptions::new().append(true).open(&bh).is_err());
    unshare(&bh).unwrap();
    assert_ne!(ino(&ah), ino(&bh));
    assert_eq!(std::fs::read(&bh).unwrap(), big, "unshare keeps the content");
    std::fs::write(&bh, b"new").unwrap();
    assert_eq!(std::fs::read(&ah).unwrap(), big, "the source is untouched");
    // release drops the shared name so a new file can be created there
    let b2 = b.host_path("big2").unwrap();
    release(&b2).unwrap();
    assert!(!b2.exists());
    std::fs::write(&b2, b"fresh").unwrap();
    assert_eq!(std::fs::read(a.host_path("big2").unwrap()).unwrap(), big);
    // private and missing files are left alone
    unshare(&bh).unwrap();
    release(&bh).unwrap();
    assert_eq!(std::fs::read(&bh).unwrap(), b"new");
    unshare(&t.path().join("missing")).unwrap();
    release(&t.path().join("missing")).unwrap();
}

#[cfg(unix)]
#[test]
fn copy_into_shares_large_binary_files_and_replaces_shared_ones() {
    use tgzx_workspace::LINK_MIN;
    let t = tempfile::tempdir().unwrap();
    let mut src = Workspace::create(&t.path().join("s")).unwrap();
    let mut dst = Workspace::create(&t.path().join("d")).unwrap();
    let big = vec![0u8; LINK_MIN as usize + 1];
    add(&mut src, e("p", Kind::Dir, 0o755, 0, "c"), b"");
    add(&mut src, e("p/big", Kind::File, 0o644, 0, "c"), &big);
    add(&mut src, e("p/t", Kind::File, 0o644, 0, "c"), b"one");
    add(&mut dst, e("q", Kind::Dir, 0o755, 0, "c"), b"");
    copy_into(&mut dst, "q", &src, "p").unwrap();
    assert_eq!(ino(&src.host_path("p/big").unwrap()), ino(&dst.host_path("q/big").unwrap()));
    // a second source overwrites the shared file without touching the first source
    let mut src2 = Workspace::create(&t.path().join("s2")).unwrap();
    add(&mut src2, e("p", Kind::Dir, 0o755, 0, "c"), b"");
    add(&mut src2, e("p/big", Kind::File, 0o644, 0, "c"), b"two");
    copy_into(&mut dst, "q", &src2, "p").unwrap();
    assert_eq!(std::fs::read(dst.host_path("q/big").unwrap()).unwrap(), b"two");
    assert_eq!(std::fs::read(src.host_path("p/big").unwrap()).unwrap(), big);
    std::fs::write(dst.host_path("q/big").unwrap(), b"three").unwrap();
    assert_eq!(std::fs::read(src2.host_path("p/big").unwrap()).unwrap(), b"two");
}
