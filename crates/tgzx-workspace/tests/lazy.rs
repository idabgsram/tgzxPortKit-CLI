//! Lazy extraction: large binary files stay in the image they came from.
#![cfg(unix)]

use std::path::Path;
use tgzx_fs::ext4::creator::Ext4Creator;
use tgzx_workspace::{
    build_ext4, content_len, extract_image, extract_image_lazy, materialize_tree, readable, release, unshare, Workspace,
};

const CTX: &str = "u:object_r:system_file:s0";

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 % 251) as u8).collect()
}

fn fixture(p: &Path) {
    let mut c = Ext4Creator::new_for_file_count(32 << 20, 40).unwrap();
    c.add_file(2, "big.bin", &pattern(1 << 20), 0o644, 0, 0, 5_000, Some(CTX)).unwrap();
    c.add_file(2, "big.txt", &vec![b'a'; 1 << 20], 0o644, 0, 0, 5_000, Some(CTX)).unwrap();
    c.add_file(2, "small.bin", b"\0x", 0o644, 0, 0, 5_000, Some(CTX)).unwrap();
    let d = c.create_dir(2, "d", 0o755, 0, 0, 1_000, Some(CTX)).unwrap();
    c.add_file(d, "inner.bin", &pattern(200_000), 0o600, 0, 2000, 5_000, Some(CTX)).unwrap();
    std::fs::write(p, c.finish()).unwrap();
}

#[test]
fn lazy_extract_keeps_large_binaries_in_the_image_until_needed() {
    let t = tempfile::tempdir().unwrap();
    let img = t.path().join("in.img");
    fixture(&img);
    let mut ws = Workspace::create(&t.path().join("ws")).unwrap();
    extract_image_lazy(&img, &mut ws, "s").unwrap();
    let big = ws.host_path("big.bin").unwrap();
    assert!(std::fs::read(&big).is_err(), "a lazy file cannot be read by accident");
    assert!(std::fs::symlink_metadata(&big).unwrap().len() < 4096);
    assert_eq!(content_len(&big).unwrap(), 1 << 20);
    assert_eq!(std::fs::read(ws.host_path("big.txt").unwrap()).unwrap(), vec![b'a'; 1 << 20]);
    assert_eq!(std::fs::read(ws.host_path("small.bin").unwrap()).unwrap(), b"\0x");

    // an image built from the lazy workspace holds the real content and metadata
    let out = t.path().join("out.img");
    build_ext4(&mut ws, &out, None).unwrap();
    let mut back = Workspace::create(&t.path().join("back")).unwrap();
    extract_image(&out, &mut back, "o").unwrap();
    assert_eq!(std::fs::read(back.host_path("big.bin").unwrap()).unwrap(), pattern(1 << 20));
    assert_eq!(std::fs::read(back.host_path("d/inner.bin").unwrap()).unwrap(), pattern(200_000));
    let e = back.get("d/inner.bin").unwrap().unwrap();
    assert_eq!((e.mode, e.gid), (0o600, 2000));

    // a clone stays lazy; unshare gives it content of its own and leaves the source lazy
    let b = ws.clone_to(&t.path().join("b")).unwrap();
    let bb = b.host_path("big.bin").unwrap();
    assert!(std::fs::read(&bb).is_err());
    unshare(&bb).unwrap();
    assert_eq!(std::fs::read(&bb).unwrap(), pattern(1 << 20));
    std::fs::write(&bb, b"changed").unwrap();
    assert!(std::fs::read(&big).is_err());
    assert_eq!(content_len(&big).unwrap(), 1 << 20);

    // release drops a lazy file; readable and materialize_tree fill content in
    let bi = b.host_path("d/inner.bin").unwrap();
    release(&bi).unwrap();
    assert!(!bi.exists());
    readable(&big).unwrap();
    assert_eq!(std::fs::read(&big).unwrap(), pattern(1 << 20));
    materialize_tree(ws.tree()).unwrap();
    assert_eq!(std::fs::read(ws.host_path("d/inner.bin").unwrap()).unwrap(), pattern(200_000));
}

#[test]
fn eager_extract_never_leaves_lazy_files() {
    let t = tempfile::tempdir().unwrap();
    let img = t.path().join("in.img");
    fixture(&img);
    let mut ws = Workspace::create(&t.path().join("ws")).unwrap();
    extract_image(&img, &mut ws, "s").unwrap();
    assert_eq!(std::fs::read(ws.host_path("big.bin").unwrap()).unwrap(), pattern(1 << 20));
}
