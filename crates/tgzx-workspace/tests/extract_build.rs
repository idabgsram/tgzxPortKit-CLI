//! Image -> workspace -> image.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use tgzx_fs::erofs::builder::ErofsBuilder;
use tgzx_fs::erofs::ErofsImage;
use tgzx_fs::ext4::creator::Ext4Creator;
use tgzx_fs::ext4::Ext4Image;
use tgzx_fs::{FileNode, FileSource};
use tgzx_workspace::{extract_image, host_name_problems, Kind, Workspace, WsError};

const CTX: &str = "u:object_r:system_file:s0";
const ROOT: u32 = 2;

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 % 251) as u8).collect()
}

/// dir, file with security.capability, 0644 symlink, empty file, 5 MiB file, name with a space.
pub fn fixture_ext4(p: &Path) {
    let mut c = Ext4Creator::new_for_file_count(32 << 20, 40).unwrap();
    let bin = c.create_dir(ROOT, "bin", 0o751, 0, 2000, 1_000, Some(CTX)).unwrap();
    let ra = c.add_file(bin, "run-as", b"\x7fELF runas", 0o750, 0, 2000, 2_000, Some(CTX)).unwrap();
    let mut xa = HashMap::new();
    xa.insert("security.selinux".to_string(), b"u:object_r:runas_exec:s0".to_vec());
    let mut cap = Vec::new();
    for w in [0x0200_0001u32, 0xC0, 0, 0, 0] {
        cap.extend_from_slice(&w.to_le_bytes());
    }
    xa.insert("security.capability".to_string(), cap);
    c.set_xattrs(ra, &xa).unwrap();
    c.add_symlink_with_mode(bin, "sh", "toybox", 0o644, 0, 2000, 3_000, Some(CTX)).unwrap();
    c.add_file(ROOT, "empty", b"", 0o600, 1000, 1000, 4_000, Some(CTX)).unwrap();
    c.add_file(ROOT, "big.bin", &pattern(5 << 20), 0o644, 0, 0, 5_000, Some(CTX)).unwrap();
    let media = c.create_dir(ROOT, "media audio", 0o755, 0, 0, 6_000, Some(CTX)).unwrap();
    c.add_file(media, "Ring Tone.ogg", b"ogg", 0o644, 0, 0, 7_000, Some(CTX)).unwrap();
    std::fs::write(p, c.finish()).unwrap();
}

pub fn fixture_erofs(ext4: &Path, out: &Path) {
    ErofsBuilder::new().build_from_ext4(&Ext4Image::open(ext4).unwrap(), out).unwrap();
}

fn walk<'a>(n: &'a FileNode, prefix: &str, out: &mut Vec<(String, &'a FileNode)>) {
    for c in &n.children {
        let p = if prefix.is_empty() { c.name.clone() } else { format!("{prefix}/{}", c.name) };
        out.push((p.clone(), c));
        walk(c, &p, out);
    }
}

/// Every node of `src` matches its workspace entry; files match on the host.
pub fn assert_ws_matches(ws: &Workspace, root: &FileNode, src: &dyn FileSource) {
    let mut all = vec![(String::new(), root)];
    walk(root, "", &mut all);
    for (p, n) in &all {
        let e = ws.get(p).unwrap().unwrap_or_else(|| panic!("{p:?} missing"));
        let kind = match n.mode & 0o170000 {
            0o040000 => Kind::Dir,
            0o120000 => Kind::Symlink,
            0o100000 => Kind::File,
            _ => panic!("unexpected type"),
        };
        assert_eq!(e.kind, kind, "{p}");
        assert_eq!((e.mode, e.uid, e.gid, e.mtime), (n.mode & 0o7777, n.uid, n.gid, n.mtime), "{p}");
        assert_eq!(e.target, n.symlink_target, "{p}");
        let want: BTreeMap<String, Vec<u8>> = src.xattrs(n.id).unwrap().into_iter().collect();
        assert_eq!(e.xattrs, want, "{p}");
        let host = ws.host_path(p).unwrap();
        match kind {
            Kind::File => {
                let mut v = Vec::new();
                src.read_to(n.id, &mut v).unwrap();
                assert!(std::fs::read(&host).unwrap() == v, "{p} content");
            }
            Kind::Dir => assert!(host.is_dir(), "{p}"),
            _ => assert!(std::fs::symlink_metadata(&host).is_err(), "{p} must not exist on host"),
        }
    }
    let mut n = 0;
    count(ws, "", &mut n);
    assert_eq!(n, all.len(), "entry count");
}

fn count(ws: &Workspace, dir: &str, n: &mut usize) {
    *n += 1;
    for c in ws.children(dir).unwrap() {
        if c.kind == Kind::Dir {
            count(ws, &c.path, n);
        } else {
            *n += 1;
        }
    }
}

#[test]
fn extract_ext4_matches_tree() {
    let t = tempfile::tempdir().unwrap();
    let img = t.path().join("a.ext4");
    fixture_ext4(&img);
    let mut ws = Workspace::create(&t.path().join("ws")).unwrap();
    let st = extract_image(&img, &mut ws, "system.img").unwrap();
    assert_eq!((st.files, st.dirs, st.links), (4, 2, 1));
    let src = Ext4Image::open(&img).unwrap();
    assert_ws_matches(&ws, &src.build_tree().unwrap(), &src);
    assert_eq!(ws.get("bin/run-as").unwrap().unwrap().source.as_deref(), Some("system.img"));
}

#[test]
fn extract_erofs_matches_tree() {
    let t = tempfile::tempdir().unwrap();
    let (e, img) = (t.path().join("a.ext4"), t.path().join("a.erofs"));
    fixture_ext4(&e);
    fixture_erofs(&e, &img);
    let mut ws = Workspace::create(&t.path().join("ws")).unwrap();
    extract_image(&img, &mut ws, "system.img").unwrap();
    let src = ErofsImage::open(&img).unwrap();
    assert_ws_matches(&ws, &src.build_tree().unwrap(), &src);
}

fn node(name: &str, mode: u16, children: Vec<FileNode>) -> FileNode {
    FileNode {
        id: 0,
        name: name.into(),
        path: String::new(),
        mode,
        size: 0,
        uid: 0,
        gid: 0,
        mtime: 0,
        mtime_nsec: 0,
        nlink: 1,
        selinux: None,
        symlink_target: None,
        children,
        depth: 0,
    }
}

#[test]
fn case_collisions_are_refused() {
    let f = |n: &str| node(n, 0o100644, vec![]);
    let root = node("", 0o040755, vec![node("d", 0o040755, vec![f("Foo"), f("foo"), f("a:b"), f("x."), f("ok")])]);
    let mut p = host_name_problems(&root, true, false);
    p.sort();
    assert_eq!(p, vec!["d/Foo", "d/foo"]);
    let mut p = host_name_problems(&root, false, true);
    p.sort();
    assert_eq!(p, vec!["d/a:b", "d/x."]);
    assert!(host_name_problems(&root, false, false).is_empty());
}

#[test]
fn extract_refuses_before_writing() {
    let t = tempfile::tempdir().unwrap();
    let img = t.path().join("a.ext4");
    let mut c = Ext4Creator::new_for_file_count(16 << 20, 20).unwrap();
    c.add_file(ROOT, "a:b", b"x", 0o644, 0, 0, 0, Some(CTX)).unwrap();
    c.add_file(ROOT, "zz", b"y", 0o644, 0, 0, 0, Some(CTX)).unwrap();
    std::fs::write(&img, c.finish()).unwrap();
    let mut ws = Workspace::create(&t.path().join("ws")).unwrap();
    match tgzx_workspace::extract_image_checked(&img, &mut ws, "x", false, true) {
        Err(WsError::Collision(l)) => assert_eq!(l, vec!["a:b"]),
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("expected collision"),
    }
    assert_eq!(std::fs::read_dir(ws.tree()).unwrap().count(), 0);
    assert!(ws.children("").unwrap().is_empty());
}

#[test]
fn sparse_image_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let (img, sp) = (t.path().join("a.ext4"), t.path().join("a.simg"));
    fixture_ext4(&img);
    tgzx_fs::simg::img2simg(&img, &sp, 4096).unwrap();
    let mut ws = Workspace::create(&t.path().join("ws")).unwrap();
    let e = extract_image(&sp, &mut ws, "x").err().expect("error").to_string();
    assert!(e.contains("sparse"), "{e}");
}
