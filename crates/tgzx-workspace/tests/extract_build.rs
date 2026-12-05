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
            _ => {
                // Symlinks and special files have an empty placeholder so shell globs see them.
                let m = std::fs::symlink_metadata(&host).unwrap_or_else(|_| panic!("{p}: placeholder missing"));
                assert!(m.is_file() && m.len() == 0, "{p}: placeholder must be an empty file");
            }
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

// ── Task 3: build back ───────────────────────────────────────────────────────

use sha2::{Digest, Sha256};
use tgzx_workspace::{build_erofs, build_ext4};

/// Same paths, kinds, modes, owners, targets, xattrs and contents.
fn assert_same_images(a: (&FileNode, &dyn FileSource), b: (&FileNode, &dyn FileSource)) {
    let (mut x, mut y) = (Vec::new(), Vec::new());
    walk(a.0, "", &mut x);
    walk(b.0, "", &mut y);
    let ym: HashMap<&str, &FileNode> = y.iter().map(|(p, n)| (p.as_str(), *n)).collect();
    assert_eq!(x.len(), y.len(), "entry count");
    for (p, n) in &x {
        let m = ym.get(p.as_str()).unwrap_or_else(|| panic!("{p} missing"));
        assert_eq!((n.mode, n.uid, n.gid, &n.symlink_target), (m.mode, m.uid, m.gid, &m.symlink_target), "{p}");
        assert_eq!(a.1.xattrs(n.id).unwrap(), b.1.xattrs(m.id).unwrap(), "{p} xattrs");
        if n.mode & 0o170000 == 0o100000 {
            let (mut u, mut v) = (Vec::new(), Vec::new());
            a.1.read_to(n.id, &mut u).unwrap();
            b.1.read_to(m.id, &mut v).unwrap();
            assert!(u == v, "{p} content");
        }
    }
    assert_eq!(a.1.xattrs(a.0.id).unwrap(), b.1.xattrs(b.0.id).unwrap(), "root xattrs");
}

#[test]
fn roundtrip_ext4_and_erofs_identical_metadata() {
    let t = tempfile::tempdir().unwrap();
    let img = t.path().join("a.ext4");
    fixture_ext4(&img);
    let mut ws = Workspace::create(&t.path().join("ws")).unwrap();
    extract_image(&img, &mut ws, "a").unwrap();
    let src = Ext4Image::open(&img).unwrap();
    let st = src.build_tree().unwrap();

    let (e, r) = (t.path().join("b.ext4"), t.path().join("b.erofs"));
    build_ext4(&mut ws, &e, None).unwrap();
    build_erofs(&mut ws, &r, true).unwrap();
    let be = Ext4Image::open(&e).unwrap();
    assert_same_images((&st, &src), (&be.build_tree().unwrap(), &be));
    let br = ErofsImage::open(&r).unwrap();
    assert_same_images((&st, &src), (&br.build_tree().unwrap(), &br));
}

struct Gen(u64, u64);
impl std::io::Read for Gen {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = (self.1 - self.0).min(buf.len() as u64) as usize;
        for (k, b) in buf[..n].iter_mut().enumerate() {
            *b = ((self.0 + k as u64) * 31 % 253) as u8;
        }
        self.0 += n as u64;
        Ok(n)
    }
}

#[test]
fn big_file_streams_through_workspace() {
    const N: u64 = 200 << 20;
    let t = tempfile::tempdir().unwrap();
    let img = t.path().join("a.ext4");
    let mut c = Ext4Creator::create_in_file(&img, 512 << 20, 10).unwrap();
    c.add_file_from_reader(ROOT, "big", N, &mut Gen(0, N), 0o644, 0, 0, 0, Some(CTX)).unwrap();
    c.finish_file().unwrap();
    let mut ws = Workspace::create(&t.path().join("ws")).unwrap();
    extract_image(&img, &mut ws, "a").unwrap();
    let mut want = Sha256::new();
    std::io::copy(&mut Gen(0, N), &mut want).unwrap();
    let want = want.finalize();
    let out = t.path().join("b.erofs");
    build_erofs(&mut ws, &out, true).unwrap();
    let r = ErofsImage::open(&out).unwrap();
    let tree = r.build_tree().unwrap();
    let big = tree.children.iter().find(|c| c.name == "big").unwrap();
    let mut h = HashW(Sha256::new());
    assert_eq!(r.read_file_to(big.id, &mut h).unwrap(), N);
    assert_eq!(h.0.finalize(), want);
}

struct HashW(Sha256);
impl std::io::Write for HashW {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.update(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
