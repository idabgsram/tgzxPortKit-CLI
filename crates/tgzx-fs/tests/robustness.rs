mod common;

use common::*;
use tgzx_fs::erofs::ErofsImage;
use tgzx_fs::ext4::Ext4Image;
use tgzx_fs::lp::builder::{lpmake, LpGroup, LpMakeArgs, LpPartition};
use tgzx_fs::lp::parser::open_super_img;
use tgzx_fs::FsError;

fn truncate(src: &std::path::Path, dst: &std::path::Path, len: usize) {
    let data = std::fs::read(src).unwrap();
    std::fs::write(dst, &data[..len.min(data.len())]).unwrap();
}

#[test]
fn ext4_open_truncated_is_error() {
    let t = tempfile::tempdir().unwrap();
    let img = t.path().join("a.img");
    ext4_image(&img, 1 << 20, &[("x".into(), b"hello".to_vec())]);
    let cut = t.path().join("cut.img");
    truncate(&img, &cut, 2000);
    let r = no_panic("Ext4Image::open", || Ext4Image::open(&cut).map(|_| ()));
    assert!(r.is_err());
}

#[test]
fn ext4_open_garbage_is_error() {
    let t = tempfile::tempdir().unwrap();
    let img = t.path().join("g.img");
    std::fs::write(&img, vec![0xA5u8; 1 << 20]).unwrap();
    let r = no_panic("Ext4Image::open", || Ext4Image::open(&img).map(|_| ()));
    assert!(r.is_err());
}

#[test]
fn ext4_unsupported_feature_named() {
    let t = tempfile::tempdir().unwrap();
    let img = t.path().join("a.img");
    ext4_image(&img, 1 << 20, &[("x".into(), b"hello".to_vec())]);
    let mut data = std::fs::read(&img).unwrap();
    // superblock at 1024, s_feature_incompat at +0x60; INCOMPAT_INLINE_DATA = 0x8000
    let off = 1024 + 0x60;
    let v = u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) | 0x8000;
    data[off..off + 4].copy_from_slice(&v.to_le_bytes());
    std::fs::write(&img, &data).unwrap();
    match Ext4Image::open(&img) {
        Err(FsError::UnsupportedFeature(s)) => assert!(s.contains("inline_data"), "{s}"),
        other => panic!("expected UnsupportedFeature, got {:?}", other.map(|_| ())),
    }
}

fn ext4_with_feature_bit(dir: &std::path::Path, field_off: usize, bit: u32) -> std::path::PathBuf {
    let img = dir.join("f.img");
    ext4_image(&img, 1 << 20, &[("x".into(), b"hello".to_vec())]);
    let mut data = std::fs::read(&img).unwrap();
    let off = 1024 + field_off;
    let v = u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) | bit;
    data[off..off + 4].copy_from_slice(&v.to_le_bytes());
    std::fs::write(&img, &data).unwrap();
    img
}

#[test]
fn ext4_bigalloc_named() {
    let t = tempfile::tempdir().unwrap();
    let img = ext4_with_feature_bit(t.path(), 0x64, 0x0200);
    match Ext4Image::open(&img) {
        Err(FsError::UnsupportedFeature(s)) => assert!(s.contains("bigalloc"), "{s}"),
        other => panic!("expected UnsupportedFeature, got {:?}", other.map(|_| ())),
    }
}

#[test]
fn ext4_shared_blocks_read_ok_write_refused() {
    let t = tempfile::tempdir().unwrap();
    let img = ext4_with_feature_bit(t.path(), 0x64, 0x4000);
    assert!(Ext4Image::open(&img).is_ok());
    match Ext4Image::open_rw(&img) {
        Err(FsError::UnsupportedFeature(s)) => assert!(s.contains("shared_blocks"), "{s}"),
        other => panic!("expected UnsupportedFeature, got {:?}", other.map(|_| ())),
    }
}

#[test]
fn erofs_open_truncated_is_error() {
    let t = tempfile::tempdir().unwrap();
    let ext4 = t.path().join("a.img");
    ext4_image(&ext4, 8 << 20, &sample_files());
    let ero = t.path().join("a.erofs");
    erofs_from_ext4(&ext4, &ero, true);
    let cut = t.path().join("cut.erofs");
    truncate(&ero, &cut, 600);
    let r = no_panic("ErofsImage::open", || ErofsImage::open(&cut).and_then(|i| i.build_tree()).map(|_| ()));
    assert!(r.is_err());
}

#[test]
fn lp_open_truncated_is_error() {
    let t = tempfile::tempdir().unwrap();
    let sys = t.path().join("system.img");
    ext4_image(&sys, 4 << 20, &[("x".into(), b"hello".to_vec())]);
    let args = LpMakeArgs {
        device_size: 16 << 20,
        metadata_size: 65536,
        metadata_slots: 2,
        sparse: false,
        virtual_ab: false,
        groups: vec![LpGroup { name: "main".into(), max_size: 0 }],
        partitions: vec![LpPartition { name: "system".into(), readonly: true, size: 4 << 20, group: "main".into() }],
        images: [("system".to_string(), sys.clone())].into_iter().collect(),
        super_name: "super".into(),
    };
    let sup = t.path().join("super.img");
    lpmake(&args, &sup).unwrap();
    let cut = t.path().join("cut.img");
    truncate(&sup, &cut, 6000);
    let r = no_panic("open_super_img", || open_super_img(&cut).map(|_| ()));
    assert!(r.is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn erofs_unsupported_algorithm_named() {
    let t = tempfile::tempdir().unwrap();
    let files = vec![("big.txt".to_string(), text(200_000, 9))];
    let dir = staging_dir(t.path(), &files);
    let img = t.path().join("lzma.erofs");
    let st = std::process::Command::new("mkfs.erofs").arg("-zlzma").arg(&img).arg(&dir).output()
        .expect("mkfs.erofs (erofs-utils) is needed for this test");
    assert!(st.status.success());
    let image = ErofsImage::open(&img).unwrap();
    let tree = image.build_tree().unwrap();
    let node = find(&tree, "big.txt").unwrap();
    match no_panic("read_file", || image.read_file(node.id)) {
        Err(FsError::UnsupportedFeature(s)) => assert!(s.contains("algorithm"), "{s}"),
        other => panic!("expected UnsupportedFeature, got {:?}", other.map(|v| v.len())),
    }
}
