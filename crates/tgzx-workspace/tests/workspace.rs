//! Workspace: meta.db entries next to a host directory tree.

use std::collections::BTreeMap;
use tgzx_workspace::{Entry, Kind, Workspace, WsError};

fn entry(path: &str, kind: Kind) -> Entry {
    Entry {
        path: path.into(),
        kind,
        mode: 0o644,
        uid: 0,
        gid: 0,
        mtime: 0,
        mtime_nsec: 0,
        target: None,
        rdev: 0,
        xattrs: BTreeMap::new(),
        source: None,
    }
}

fn paths(ws: &Workspace, dir: &str) -> Vec<String> {
    ws.children(dir).unwrap().into_iter().map(|e| e.path).collect()
}

#[test]
fn create_open_roundtrip() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path().join("ws");
    let mut e = entry("system/bin/run-as", Kind::File);
    e.mode = 0o750;
    e.uid = 0;
    e.gid = 2000;
    e.mtime = 1_230_768_000;
    e.source = Some("system.img".into());
    e.xattrs.insert("security.selinux".into(), b"u:object_r:runas_exec:s0".to_vec());
    e.xattrs.insert("security.capability".into(), (0u8..20).collect());
    let mut link = entry("system/bin/sh", Kind::Symlink);
    link.target = Some("toybox".into());
    {
        let mut ws = Workspace::create(&d).unwrap();
        assert!(ws.tree().is_dir());
        let root = ws.get("").unwrap().expect("root entry");
        assert_eq!((root.kind, root.mode, root.uid, root.gid), (Kind::Dir, 0o755, 0, 0));
        ws.put(&entry("system", Kind::Dir)).unwrap();
        ws.put(&entry("system/bin", Kind::Dir)).unwrap();
        ws.put(&e).unwrap();
        ws.put(&link).unwrap();
    }
    let ws = Workspace::open(&d).unwrap();
    assert_eq!(ws.get("system/bin/run-as").unwrap(), Some(e));
    assert_eq!(ws.get("system/bin/sh").unwrap(), Some(link));
    assert_eq!(ws.selinux("system/bin/run-as").unwrap().as_deref(), Some("u:object_r:runas_exec:s0"));
    assert_eq!(paths(&ws, "system/bin"), vec!["system/bin/run-as", "system/bin/sh"]);
    assert!(Workspace::open(&t.path().join("nope")).is_err());
}

#[test]
fn put_replaces_xattrs() {
    let t = tempfile::tempdir().unwrap();
    let mut ws = Workspace::create(&t.path().join("ws")).unwrap();
    let mut e = entry("a", Kind::File);
    e.xattrs.insert("user.x".into(), b"1".to_vec());
    ws.put(&e).unwrap();
    e.xattrs.clear();
    e.xattrs.insert("security.selinux".into(), b"ctx\0".to_vec());
    ws.put(&e).unwrap();
    assert_eq!(ws.get("a").unwrap().unwrap().xattrs, e.xattrs);
    assert_eq!(ws.selinux("a").unwrap().as_deref(), Some("ctx"));
}

#[test]
fn remove_tree_removes_descendants_only() {
    let t = tempfile::tempdir().unwrap();
    let mut ws = Workspace::create(&t.path().join("ws")).unwrap();
    for (p, k) in [("a", Kind::Dir), ("a/b", Kind::File), ("ab", Kind::File)] {
        let mut e = entry(p, k);
        e.xattrs.insert("security.selinux".into(), b"c".to_vec());
        ws.put(&e).unwrap();
    }
    assert_eq!(ws.remove_tree("a").unwrap(), 2);
    assert_eq!(paths(&ws, ""), vec!["ab"]);
    assert!(ws.get("a/b").unwrap().is_none());
}

#[test]
fn rename_tree_moves_descendants() {
    let t = tempfile::tempdir().unwrap();
    let mut ws = Workspace::create(&t.path().join("ws")).unwrap();
    for (p, k) in [("a", Kind::Dir), ("a/b", Kind::Dir), ("a/b/c", Kind::File), ("x", Kind::Dir)] {
        ws.put(&entry(p, k)).unwrap();
    }
    ws.rename_tree("a/b", "x/b").unwrap();
    assert!(ws.get("a/b").unwrap().is_none());
    assert_eq!(ws.get("x/b/c").unwrap().unwrap().path, "x/b/c");
    assert_eq!(paths(&ws, "x"), vec!["x/b"]);
}

#[test]
fn like_wildcards_are_literal() {
    let t = tempfile::tempdir().unwrap();
    let mut ws = Workspace::create(&t.path().join("ws")).unwrap();
    for p in ["a_b", "a_b/c", "axb", "axb/c", "a%", "a%/c", "aZ/c"] {
        ws.put(&entry(p, Kind::File)).unwrap();
    }
    ws.remove_tree("a_b").unwrap();
    ws.remove_tree("a%").unwrap();
    assert!(ws.get("axb/c").unwrap().is_some());
    assert!(ws.get("aZ/c").unwrap().is_some());
    assert!(ws.get("a_b/c").unwrap().is_none());
}

#[test]
fn host_path_rejects_escape() {
    let t = tempfile::tempdir().unwrap();
    let ws = Workspace::create(&t.path().join("ws")).unwrap();
    assert_eq!(ws.host_path("system/bin").unwrap(), ws.tree().join("system").join("bin"));
    assert_eq!(ws.host_path("").unwrap(), ws.tree().to_path_buf());
    for bad in ["../x", "/etc", "a/../../x", "a/./b", "a//b", "a\\b", "a/"] {
        assert!(matches!(ws.host_path(bad), Err(WsError::BadPath(_))), "{bad}");
    }
}

fn ctx_entry(path: &str, kind: Kind, ctx: &[u8]) -> Entry {
    let mut e = entry(path, kind);
    e.xattrs.insert("security.selinux".into(), ctx.to_vec());
    e
}

#[test]
fn reconcile_follows_host_changes() {
    let t = tempfile::tempdir().unwrap();
    let mut ws = Workspace::create(&t.path().join("ws")).unwrap();
    ws.put(&ctx_entry("", Kind::Dir, b"u:object_r:root_file:s0\0")).unwrap();
    ws.put(&ctx_entry("etc", Kind::Dir, b"u:object_r:system_file:s0")).unwrap();
    std::fs::create_dir_all(ws.host_path("etc").unwrap()).unwrap();
    for f in ["etc/gone", "etc/keep"] {
        ws.put(&entry(f, Kind::File)).unwrap();
        std::fs::write(ws.host_path(f).unwrap(), b"x").unwrap();
    }
    ws.put(&entry("etc/old", Kind::Dir)).unwrap();
    ws.put(&entry("etc/old/sub", Kind::File)).unwrap();
    let mut link = entry("etc/link", Kind::Symlink);
    link.target = Some("/system/x".into());
    ws.put(&link).unwrap();
    std::fs::write(ws.host_path("etc/link").unwrap(), b"").unwrap(); // placeholder
    let mut link2 = entry("etc/link2", Kind::Symlink);
    link2.target = Some("/system/y".into());
    ws.put(&link2).unwrap();
    std::fs::write(ws.host_path("etc/link2").unwrap(), b"real content").unwrap(); // overwritten by a script

    std::fs::remove_file(ws.host_path("etc/gone").unwrap()).unwrap();
    std::fs::write(ws.host_path("etc/new").unwrap(), b"n").unwrap();
    std::fs::create_dir_all(ws.host_path("etc/nd/deep").unwrap()).unwrap();
    std::fs::write(ws.host_path("top").unwrap(), b"t").unwrap();

    let st = ws.reconcile().unwrap();
    assert!(ws.get("etc/gone").unwrap().is_none());
    assert!(ws.get("etc/old").unwrap().is_none() && ws.get("etc/old/sub").unwrap().is_none());
    assert_eq!(ws.get("etc/link").unwrap().unwrap().kind, Kind::Symlink);
    assert_eq!(ws.get("etc/link2").unwrap().unwrap().kind, Kind::File);
    assert_eq!(st.replaced, vec!["etc/link2".to_string()]);
    let n = ws.get("etc/new").unwrap().unwrap();
    assert_eq!((n.kind, n.mode, n.uid, n.gid), (Kind::File, 0o644, 0, 0));
    assert_eq!(n.xattrs["security.selinux"], b"u:object_r:system_file:s0");
    let d = ws.get("etc/nd/deep").unwrap().unwrap();
    assert_eq!((d.kind, d.mode), (Kind::Dir, 0o755));
    assert_eq!(d.xattrs["security.selinux"], b"u:object_r:system_file:s0");
    assert_eq!(ws.get("top").unwrap().unwrap().xattrs["security.selinux"], b"u:object_r:root_file:s0\0");
    assert_eq!(st.added, 4);
    assert_eq!(st.removed, 3);
    // A second pass finds nothing to do.
    let again = ws.reconcile().unwrap();
    assert_eq!((again.added, again.removed, again.replaced.len()), (0, 0, 0));
}

#[test]
fn subtree_lists_path_and_descendants() {
    let t = tempfile::tempdir().unwrap();
    let mut ws = Workspace::create(&t.path().join("ws")).unwrap();
    for (p, k) in [("a", Kind::Dir), ("a/b", Kind::File), ("ab", Kind::File), ("a/c", Kind::Symlink)] {
        ws.put(&entry(p, k)).unwrap();
    }
    let got: Vec<String> = ws.subtree("a").unwrap().into_iter().map(|e| e.path).collect();
    assert_eq!(got, ["a", "a/b", "a/c"]);
}

#[test]
fn case_sibling_paths_are_separate() {
    let t = tempfile::tempdir().unwrap();
    let mut w = Workspace::create(&t.path().join("ws")).unwrap();
    for (p, k) in [("a", Kind::Dir), ("a/app", Kind::Dir), ("a/app/x", Kind::File), ("a/App", Kind::Dir), ("a/App/y", Kind::File), ("a/foo", Kind::Dir), ("a/Foo", Kind::Dir), ("a/Foo/z", Kind::File)] {
        let e = w.default_entry(p, k).unwrap();
        w.put(&e).unwrap();
    }
    w.remove_tree("a/App").unwrap();
    assert!(w.get("a/app/x").unwrap().is_some(), "case sibling removed");
    assert_eq!(w.subtree("a/app").unwrap().len(), 2);
    assert_eq!(w.children("a").unwrap().len(), 3);
    w.rename_tree("a/foo", "a/bar").unwrap();
    assert!(w.get("a/Foo/z").unwrap().is_some(), "case sibling renamed");
}
