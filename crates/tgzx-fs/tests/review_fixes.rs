//! Regression tests for the whole-branch review findings.

mod common;

use common::{find, CTX};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tgzx_fs::erofs::builder::ErofsBuilder;
use tgzx_fs::erofs::ErofsImage;
use tgzx_fs::ext4::creator::Ext4Creator;
use tgzx_fs::ext4::Ext4Image;
use tgzx_fs::lp::{lpmake, lpunpack, LpGroup, LpMakeArgs, LpPartition};
use tgzx_fs::FsError;

const ROOT: u32 = 2;
const MIB: u64 = 1 << 20;

// ── xattrs other than security.selinux survive copies ────────────────────────

fn cap_value() -> Vec<u8> {
    // vfs_cap_data v2: magic_etc, permitted lo, inheritable lo, permitted hi, inheritable hi
    let mut v = Vec::new();
    for w in [0x0200_0001u32, 0x0000_3000, 0, 0, 0] {
        v.extend_from_slice(&w.to_le_bytes());
    }
    v
}

fn xattr_source(p: &Path) -> HashMap<String, HashMap<String, Vec<u8>>> {
    let mut c = Ext4Creator::new_for_file_count(16 << 20, 30).unwrap();
    let bin = c.create_dir(ROOT, "bin", 0o755, 0, 2000, 0, Some(CTX)).unwrap();
    let a = c.add_file(bin, "cap", b"\x7fELF", 0o750, 0, 2000, 0, Some(CTX)).unwrap();
    let b = c.add_file(bin, "big", b"data", 0o644, 0, 0, 0, Some(CTX)).unwrap();
    let mut want = HashMap::new();
    let mut xa = HashMap::new();
    xa.insert("security.selinux".to_string(), format!("{CTX}\0").into_bytes());
    xa.insert("security.capability".to_string(), cap_value());
    c.set_xattrs(a, &xa).unwrap();
    want.insert("bin/cap".to_string(), xa);
    // Too large for the inode body: goes to an xattr block.
    let mut xb = HashMap::new();
    xb.insert("security.selinux".to_string(), format!("{CTX}\0").into_bytes());
    xb.insert("user.note".to_string(), vec![b'n'; 300]);
    xb.insert("trusted.t".to_string(), b"v".to_vec());
    c.set_xattrs(b, &xb).unwrap();
    want.insert("bin/big".to_string(), xb);
    // SELinux context stored without the trailing NUL (as in many vendor images).
    let n = c.add_file(bin, "nonul", b"x", 0o644, 0, 0, 0, None).unwrap();
    let mut xn = HashMap::new();
    xn.insert("security.selinux".to_string(), CTX.as_bytes().to_vec());
    c.set_xattrs(n, &xn).unwrap();
    want.insert("bin/nonul".to_string(), xn);
    std::fs::write(p, c.finish()).unwrap();
    want
}

fn check_xattrs(tree: &tgzx_fs::FileNode, read: impl Fn(u64) -> HashMap<String, Vec<u8>>, want: &HashMap<String, HashMap<String, Vec<u8>>>, what: &str) {
    for (path, xa) in want {
        let n = find(tree, path).unwrap_or_else(|| panic!("{what}: {path} missing"));
        assert_eq!(&read(n.id), xa, "{what}: {path}");
    }
}

#[test]
fn xattrs_survive_ext4_copy_and_erofs_roundtrip() {
    let t = tempfile::tempdir().unwrap();
    let a = t.path().join("a.ext4");
    let want = xattr_source(&a);
    let src = Ext4Image::open(&a).unwrap();
    check_xattrs(&src.build_tree().unwrap(), |id| src.read_xattrs(id as u32).unwrap(), &want, "source");

    // ext4 -> ext4
    let b = t.path().join("b.ext4");
    let mut c = Ext4Creator::create_in_file(&b, 16 << 20, 30).unwrap();
    src.copy_tree_to(&mut c, &src.build_tree().unwrap()).unwrap();
    c.finish_file().unwrap();
    let copied = Ext4Image::open(&b).unwrap();
    check_xattrs(&copied.build_tree().unwrap(), |id| copied.read_xattrs(id as u32).unwrap(), &want, "ext4 copy");

    // ext4 -> erofs -> ext4
    let e = t.path().join("c.erofs");
    ErofsBuilder::new().build_from_ext4(&copied, &e).unwrap();
    let er = ErofsImage::open(&e).unwrap();
    check_xattrs(&er.build_tree().unwrap(), |id| er.read_xattrs(id).unwrap(), &want, "erofs");
    let d = t.path().join("d.ext4");
    let mut c = Ext4Creator::create_in_file(&d, 16 << 20, 30).unwrap();
    c.copy_tree_from(&er.build_tree().unwrap(), ROOT, &er).unwrap();
    c.finish_file().unwrap();
    let back = Ext4Image::open(&d).unwrap();
    check_xattrs(&back.build_tree().unwrap(), |id| back.read_xattrs(id as u32).unwrap(), &want, "erofs->ext4");

    #[cfg(target_os = "linux")]
    if std::process::Command::new("e2fsck").arg("-V").output().is_ok() {
        for img in [&a, &b, &d] {
            let st = std::process::Command::new("e2fsck").args(["-fn"]).arg(img).output().unwrap();
            assert!(st.status.success(), "{}: {}", img.display(), String::from_utf8_lossy(&st.stdout));
        }
    }
}

#[test]
fn deleting_file_frees_its_xattr_block() {
    let t = tempfile::tempdir().unwrap();
    let a = t.path().join("a.ext4");
    xattr_source(&a);
    let mut c = Ext4Creator::open_file(&a).unwrap();
    let free_before = c.free_blocks_count();
    let (bin, _) = c.lookup(ROOT, "bin").unwrap();
    c.delete_entry(bin, "big").unwrap();
    // one data block + one xattr block
    assert_eq!(c.free_blocks_count(), free_before + 2);
}

// ── sparse header that never advances ────────────────────────────────────────

#[test]
fn sparse_header_with_zero_sized_chunks_is_error_quickly() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("evil.simg");
    let mut h = Vec::new();
    h.extend_from_slice(&0xED26_FF3Au32.to_le_bytes());
    h.extend_from_slice(&1u16.to_le_bytes());
    h.extend_from_slice(&0u16.to_le_bytes());
    h.extend_from_slice(&28u16.to_le_bytes());
    h.extend_from_slice(&12u16.to_le_bytes());
    h.extend_from_slice(&4096u32.to_le_bytes());
    h.extend_from_slice(&1u32.to_le_bytes()); // total_blks
    h.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // total_chunks
    h.extend_from_slice(&0u32.to_le_bytes()); // crc
    h.extend_from_slice(&0xCAC3u16.to_le_bytes());
    h.extend_from_slice(&0u16.to_le_bytes());
    h.extend_from_slice(&0u32.to_le_bytes()); // 0 blocks
    h.extend_from_slice(&0u32.to_le_bytes()); // total_sz 0: never advances
    std::fs::write(&p, h).unwrap();
    let start = Instant::now();
    assert!(tgzx_fs::sparse::SparseReader::open(&p).is_err());
    assert!(start.elapsed() < Duration::from_secs(5));
}

// ── lpmake input validation and output safety ────────────────────────────────

fn lp_args(parts: &[(&str, u64)], images: HashMap<String, PathBuf>) -> LpMakeArgs {
    LpMakeArgs {
        device_size: 16 * MIB,
        metadata_size: 65536,
        metadata_slots: 2,
        sparse: false,
        virtual_ab: false,
        groups: vec![LpGroup { name: "main".into(), max_size: 0 }],
        partitions: parts
            .iter()
            .map(|(n, s)| LpPartition { name: n.to_string(), readonly: true, size: *s, group: "main".into() })
            .collect(),
        images,
        super_name: "super".into(),
    }
}

#[test]
fn lpmake_rejects_partition_size_not_multiple_of_4096() {
    let t = tempfile::tempdir().unwrap();
    for sparse in [false, true] {
        let mut a = lp_args(&[("a", 8704), ("b", 4096)], HashMap::new());
        a.sparse = sparse;
        match lpmake(&a, &t.path().join("s.img")) {
            Err(e) => assert!(e.to_string().contains("4096"), "{e}"),
            Ok(()) => panic!("expected error (sparse={sparse})"),
        }
    }
}

#[test]
fn lpmake_rejects_unsafe_partition_names() {
    let t = tempfile::tempdir().unwrap();
    for name in ["../x", "/abs", "a/b", "a\\b", "c:x", ".", "..", ""] {
        let r = lpmake(&lp_args(&[(name, 4096)], HashMap::new()), &t.path().join("s.img"));
        assert!(r.is_err(), "name {name:?} accepted");
    }
}

#[test]
fn lpmake_failure_keeps_existing_output() {
    let t = tempfile::tempdir().unwrap();
    let out = t.path().join("super.img");
    std::fs::write(&out, b"old").unwrap();
    let mut images = HashMap::new();
    images.insert("a".to_string(), t.path().join("missing.img"));
    for sparse in [false, true] {
        let mut a = lp_args(&[("a", MIB)], images.clone());
        a.sparse = sparse;
        assert!(lpmake(&a, &out).is_err());
        assert_eq!(std::fs::read(&out).unwrap(), b"old");
        assert_eq!(std::fs::read_dir(t.path()).unwrap().count(), 1, "temp file left behind");
    }
}

#[test]
fn lpunpack_failure_leaves_no_partial_file() {
    let t = tempfile::tempdir().unwrap();
    let img = t.path().join("a.raw");
    std::fs::write(&img, vec![7u8; 2 * MIB as usize]).unwrap();
    let mut images = HashMap::new();
    images.insert("a".to_string(), img);
    let sup = t.path().join("super.img");
    lpmake(&lp_args(&[("a", 2 * MIB)], images), &sup).unwrap();
    // Cut the super inside partition a's data (data starts at 1 MiB).
    std::fs::OpenOptions::new().write(true).open(&sup).unwrap().set_len(2 * MIB).unwrap();
    let out = t.path().join("out");
    assert!(lpunpack(&sup, &out).is_err());
    assert_eq!(std::fs::read_dir(&out).unwrap().count(), 0);
}

// ── ext4 open_file on a truncated image ──────────────────────────────────────

#[test]
fn ext4_open_file_truncated_image_is_error() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("a.img");
    let c = Ext4Creator::create_in_file(&p, 64 << 20, 20).unwrap();
    c.finish_file().unwrap();
    std::fs::OpenOptions::new().write(true).open(&p).unwrap().set_len(8 << 20).unwrap();
    let r = common::no_panic("open_file", || Ext4Creator::open_file(&p).map(|_| ()));
    assert!(r.is_err());
}

// ── free space check before file-backed builds ───────────────────────────────

#[test]
fn ensure_free_space_reports_shortage_as_io_error() {
    let t = tempfile::tempdir().unwrap();
    tgzx_fs::backing::ensure_free_space(t.path(), 1 << 20).unwrap();
    match tgzx_fs::backing::ensure_free_space(t.path(), u64::MAX) {
        Err(FsError::Io(e)) => assert!(e.to_string().contains("free"), "{e}"),
        other => panic!("expected Io error, got {other:?}"),
    }
}
