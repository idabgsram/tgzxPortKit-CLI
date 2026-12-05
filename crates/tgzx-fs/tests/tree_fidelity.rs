//! Directory and metadata fidelity across ext4 copy and EROFS build.

mod common;

use common::{find, CTX};
use std::path::Path;
use tgzx_fs::erofs::builder::ErofsBuilder;
use tgzx_fs::erofs::ErofsImage;
use tgzx_fs::ext4::creator::Ext4Creator;
use tgzx_fs::ext4::Ext4Image;

const ROOT: u32 = 2;
const N: usize = 600;

/// Names of varied length, added in an order that is not sorted, including names
/// that sort before "." ('+', '-') like real Android trees.
fn names() -> Vec<String> {
    let mut v: Vec<String> = (0..N)
        .map(|i| {
            let pad = "x".repeat((i * 7) % 40);
            match i % 5 {
                0 => format!("+p{i}{pad}"),
                1 => format!("-m{i}{pad}.so"),
                2 => format!("lib{pad}{i}.so"),
                3 => format!("Z{i}"),
                _ => format!("volume{i}-aidl-cpp{pad}.so"),
            }
        })
        .collect();
    v.reverse();
    v
}

fn big_dir_ext4(p: &Path) {
    let mut c = Ext4Creator::new_for_file_count(64 << 20, (N + 50) as u32).unwrap();
    let d = c.create_dir(ROOT, "lib64", 0o755, 0, 0, 0, Some(CTX)).unwrap();
    for n in names() {
        c.add_file(d, &n, n.as_bytes(), 0o644, 0, 0, 0, Some(CTX)).unwrap();
    }
    std::fs::write(p, c.finish()).unwrap();
}

fn listed(img: &ErofsImage) -> Vec<String> {
    let tree = img.build_tree().unwrap();
    let mut got: Vec<String> = find(&tree, "lib64").unwrap().children.iter().map(|c| c.name.clone()).collect();
    got.sort();
    got
}

#[test]
fn big_directory_roundtrips_through_erofs() {
    let t = tempfile::tempdir().unwrap();
    let e = t.path().join("a.ext4");
    big_dir_ext4(&e);
    let mut want = names();
    want.sort();
    for compress in [false, true] {
        let o = t.path().join(format!("a{compress}.erofs"));
        let mut b = ErofsBuilder::new();
        b.compress = compress;
        b.build_from_ext4(&Ext4Image::open(&e).unwrap(), &o).unwrap();
        assert_eq!(listed(&ErofsImage::open(&o).unwrap()), want, "compress={compress}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn big_directory_accepted_by_fsck_erofs() {
    if std::process::Command::new("fsck.erofs").arg("-V").output().is_err() {
        eprintln!("fsck.erofs not installed; skipping");
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let e = t.path().join("a.ext4");
    big_dir_ext4(&e);
    let o = t.path().join("a.erofs");
    ErofsBuilder::new().build_from_ext4(&Ext4Image::open(&e).unwrap(), &o).unwrap();
    let x = t.path().join("x");
    let st = std::process::Command::new("fsck.erofs").arg(format!("--extract={}", x.display())).arg(&o).output().unwrap();
    assert!(st.status.success(), "{}", String::from_utf8_lossy(&st.stderr));
    assert_eq!(std::fs::read_dir(x.join("lib64")).unwrap().count(), N);
}

/// A symlink's permission bits are kept as in the source (Android images carry
/// symlinks with 0644 as well as 0777).
#[test]
fn symlink_mode_preserved_through_copy_and_erofs() {
    let t = tempfile::tempdir().unwrap();
    let a = t.path().join("a.ext4");
    let mut c = Ext4Creator::new_for_file_count(16 << 20, 20).unwrap();
    c.add_symlink_with_mode(ROOT, "l644", "/system/bin/sh", 0o644, 0, 2000, 0, Some(CTX)).unwrap();
    c.add_symlink(ROOT, "l777", "/system/bin/sh", 0, 0, 0, Some(CTX)).unwrap();
    std::fs::write(&a, c.finish()).unwrap();

    let src = Ext4Image::open(&a).unwrap();
    let b = t.path().join("b.ext4");
    let mut c2 = Ext4Creator::create_in_file(&b, 16 << 20, 20).unwrap();
    src.copy_tree_to(&mut c2, &src.build_tree().unwrap()).unwrap();
    c2.finish_file().unwrap();
    let copied = Ext4Image::open(&b).unwrap();

    let o = t.path().join("c.erofs");
    ErofsBuilder::new().build_from_ext4(&copied, &o).unwrap();
    let er = ErofsImage::open(&o).unwrap();

    for tree in [src.build_tree().unwrap(), copied.build_tree().unwrap(), er.build_tree().unwrap()] {
        let l = find(&tree, "l644").unwrap();
        assert_eq!(l.mode, 0o120644);
        assert_eq!((l.uid, l.gid), (0, 2000));
        assert_eq!(l.selinux.as_deref(), Some(CTX));
        assert_eq!(find(&tree, "l777").unwrap().mode, 0o120777);
    }
}
