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
