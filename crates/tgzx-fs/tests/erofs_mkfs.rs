//! EROFS images made by erofs-utils' mkfs.erofs read back bit-exact (compact indexes,
//! big pclusters, plain). Linux only; needs mkfs.erofs on PATH.
#![cfg(target_os = "linux")]
mod common;

use common::*;
use tgzx_fs::erofs::ErofsImage;

fn check(opts: &[&str]) {
    let t = tempfile::tempdir().unwrap();
    let files = sample_files();
    let dir = staging_dir(t.path(), &files);
    let img = t.path().join("x.erofs");
    let out = std::process::Command::new("mkfs.erofs").args(opts).arg(&img).arg(&dir).output()
        .expect("mkfs.erofs (erofs-utils) is needed for this test");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let image = ErofsImage::open(&img).unwrap();
    let tree = image.build_tree().unwrap();
    for (p, data) in &files {
        let node = find(&tree, p).unwrap_or_else(|| panic!("{p} missing"));
        let got = image.read_file(node.id).unwrap_or_else(|e| panic!("{p}: {e}"));
        assert!(got == *data, "{p}: content differs ({} vs {} bytes)", got.len(), data.len());
    }
}

#[test] fn mkfs_plain() { check(&[]); }
#[test] fn mkfs_lz4_compact() { check(&["-zlz4"]); }
#[test] fn mkfs_lz4hc_compact() { check(&["-zlz4hc"]); }
#[test] fn mkfs_lz4hc_big_pcluster() { check(&["-zlz4hc", "-C65536"]); }
#[test] fn mkfs_lz4_legacy_full_index() { check(&["-zlz4", "-Elegacy-compress"]); }
