//! Ext4Creator backed by a sparse file instead of a Vec covering the whole image.

mod common;

use common::{find, CTX};
use std::path::Path;
use tgzx_fs::ext4::creator::Ext4Creator;
use tgzx_fs::ext4::Ext4Image;
use tgzx_fs::FsError;

const ROOT: u32 = 2;

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn populate(c: &mut Ext4Creator) {
    let d = c.create_dir(ROOT, "d", 0o755, 0, 0, 0, Some(CTX)).unwrap();
    c.add_file(d, "x", &pattern(5 << 20), 0o644, 1000, 2000, 0, Some(CTX)).unwrap();
}

fn read_path(img: &Ext4Image, path: &str) -> Vec<u8> {
    let tree = img.build_tree().unwrap();
    let node = find(&tree, path).unwrap_or_else(|| panic!("{path} missing"));
    img.read_file(node.id as u32).unwrap()
}

fn make_file_image(path: &Path) {
    let mut c = Ext4Creator::create_in_file(path, 64 << 20, 100).unwrap();
    populate(&mut c);
    c.finish_file().unwrap();
}

#[test]
fn create_in_file_roundtrip() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("a.img");
    make_file_image(&p);

    let img = Ext4Image::open(&p).unwrap();
    let tree = img.build_tree().unwrap();
    let x = find(&tree, "d/x").expect("d/x");
    assert_eq!(x.mode & 0o7777, 0o644);
    assert_eq!((x.uid, x.gid), (1000, 2000));
    assert_eq!(x.selinux.as_deref(), Some(CTX));
    assert_eq!(read_path(&img, "d/x"), pattern(5 << 20));
}

#[test]
fn large_sparse_image_stays_sparse() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("big.img");
    let mut c = Ext4Creator::create_in_file(&p, 8 << 30, 1000).unwrap();
    c.add_file(ROOT, "f", &pattern(1 << 20), 0o644, 0, 0, 0, Some(CTX)).unwrap();
    c.finish_file().unwrap();

    let md = std::fs::metadata(&p).unwrap();
    assert_eq!(md.len(), 8 << 30);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert!(md.blocks() * 512 < 512 << 20, "allocated {} bytes", md.blocks() * 512);
    }
    let img = Ext4Image::open(&p).unwrap();
    assert_eq!(read_path(&img, "f"), pattern(1 << 20));
}

#[test]
fn mem_and_file_backing_produce_identical_images() {
    let t = tempfile::tempdir().unwrap();
    let uuid = Some([7u8; 16]);

    let mut m = Ext4Creator::new_for_file_count_with_params(32 << 20, 50, None, uuid).unwrap();
    populate(&mut m);
    let mem = m.finish();

    let p = t.path().join("f.img");
    let mut f = Ext4Creator::create_in_file_with_params(&p, 32 << 20, 50, None, uuid).unwrap();
    populate(&mut f);
    f.finish_file().unwrap();

    assert!(std::fs::read(&p).unwrap() == mem, "file-backed image differs from in-memory image");
}

#[test]
fn create_in_file_unwritable_path_is_io_error() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("missing-dir").join("a.img");
    match Ext4Creator::create_in_file(&p, 16 << 20, 10) {
        Err(FsError::Io(_)) => {}
        other => panic!("expected Io error, got {:?}", other.map(|_| ())),
    }
}

#[test]
fn open_file_modify_persists() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("a.img");
    make_file_image(&p);

    let mut c = Ext4Creator::open_file(&p).unwrap();
    let (d, _) = c.lookup(ROOT, "d").unwrap();
    c.delete_entry(d, "x").unwrap();
    c.add_file(d, "y", b"new content", 0o600, 0, 0, 0, Some(CTX)).unwrap();
    c.finish_file().unwrap();

    let img = Ext4Image::open(&p).unwrap();
    let tree = img.build_tree().unwrap();
    assert!(find(&tree, "d/x").is_none());
    assert_eq!(read_path(&img, "d/y"), b"new content");
}

#[test]
fn ext4image_with_creator_edits_in_place() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("a.img");
    make_file_image(&p);

    let mut img = Ext4Image::open_rw(&p).unwrap();
    img.with_creator(|c| c.add_file(ROOT, "z", b"zzz", 0o644, 0, 0, 0, Some(CTX)).map(|_| ()))
        .unwrap();
    // Visible through the open image and after reopening.
    assert_eq!(read_path(&img, "z"), b"zzz");
    drop(img);
    let img = Ext4Image::open(&p).unwrap();
    assert_eq!(read_path(&img, "z"), b"zzz");
    assert_eq!(read_path(&img, "d/x"), pattern(5 << 20));
}

#[test]
fn ext4image_resize_grows_file_and_keeps_data() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("a.img");
    make_file_image(&p);

    let mut img = Ext4Image::open_rw(&p).unwrap();
    img.resize(96 << 20).unwrap();
    assert_eq!(img.image_size(), 96 << 20);
    drop(img);
    assert_eq!(std::fs::metadata(&p).unwrap().len(), 96 << 20);
    let img = Ext4Image::open(&p).unwrap();
    assert_eq!(read_path(&img, "d/x"), pattern(5 << 20));
}
