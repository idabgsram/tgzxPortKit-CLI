//! Bounded-memory EROFS: streaming reads and the two-pass builder.

mod common;

use common::{ext4_image, find, sample_files, text, noise, CTX};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::Path;
use tgzx_fs::erofs::builder::ErofsBuilder;
use tgzx_fs::erofs::ErofsImage;
use tgzx_fs::ext4::creator::Ext4Creator;
use tgzx_fs::ext4::Ext4Image;
use tgzx_fs::{FileNode, FsError};

const ROOT: u32 = 2;

/// Tree 1: the shared sample set.
fn tree1(p: &Path) {
    ext4_image(p, 32 << 20, &sample_files());
}

/// Tree 2: 200 small files of varied sizes in nested dirs (inline tails that cross blocks).
fn tree2(p: &Path) {
    let files: Vec<(String, Vec<u8>)> = (0..200)
        .map(|i| (format!("d{}/s{}/f{i}", i % 7, i % 3), text((i * 37) % 9000, i as u32)))
        .collect();
    ext4_image(p, 32 << 20, &files);
}

/// Tree 3: symlinks, labels, modes and owners.
fn tree3(p: &Path) {
    let mut c = Ext4Creator::new_for_file_count(16 << 20, 64).unwrap();
    let bin = c.create_dir(ROOT, "bin", 0o751, 0, 2000, 0, Some("u:object_r:system_file:s0")).unwrap();
    c.add_file(bin, "sh", &noise(70_000, 1), 0o755, 0, 2000, 0, Some("u:object_r:shell_exec:s0")).unwrap();
    c.add_symlink(bin, "ls", "toybox", 0, 2000, 0, Some(CTX)).unwrap();
    c.add_symlink(ROOT, "long", &"x/".repeat(100), 0, 0, 0, None).unwrap();
    c.add_file(ROOT, "plain", b"no label", 0o600, 1000, 1000, 0, None).unwrap();
    std::fs::write(p, c.finish()).unwrap();
}

fn sha_file(p: &Path) -> String {
    let mut h = Sha256::new();
    std::io::copy(&mut std::fs::File::open(p).unwrap(), &mut h).unwrap();
    format!("{:x}", h.finalize())
}

fn build_flat(ext4: &Path, out: &Path) {
    let src = Ext4Image::open(ext4).unwrap();
    ErofsBuilder::new().build_from_ext4(&src, out).unwrap();
}

/// Records the oracle hashes below (re-recorded when EROFS started keeping per-file mtimes).
#[test]
#[ignore]
fn print_oracle_hashes() {
    let t = tempfile::tempdir().unwrap();
    for (i, f) in [tree1 as fn(&Path), tree2, tree3].iter().enumerate() {
        let e = t.path().join(format!("t{i}.ext4"));
        let o = t.path().join(format!("t{i}.erofs"));
        f(&e);
        build_flat(&e, &o);
        println!("ORACLE {i} {}", sha_file(&o));
    }
}

const ORACLE: [&str; 3] = [
    "1ead885931e22b9fc29346a46de3912804e9809ad954a6e4ca5ce51a3f9e23ef",
    "ed2de85eb7970433341a42b6618355f65e8a46071f51a1732a553341a6886c67",
    "5bb1cb1aad9e392e3245fc5198bc85b6b5c43ceb9f3d8bc0060a17b15e6141c9",
];
const TREES: [fn(&Path); 3] = [tree1, tree2, tree3];

struct HashW(Sha256);
impl Write for HashW {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.update(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Every regular file / symlink under `node`, as (path, node).
fn walk<'a>(node: &'a FileNode, prefix: &str, out: &mut Vec<(String, &'a FileNode)>) {
    for c in &node.children {
        let p = if prefix.is_empty() { c.name.clone() } else { format!("{prefix}/{}", c.name) };
        let ft = c.mode & 0o170000;
        if ft == 0o100000 || ft == 0o120000 {
            out.push((p.clone(), c));
        }
        walk(c, &p, out);
    }
}

/// Checks that every file of the ext4 source reads back identically from the EROFS image,
/// through both read_file and read_file_to, with the same mode/owner/label.
fn assert_same_content(ext4: &Path, erofs: &Path) {
    let src = Ext4Image::open(ext4).unwrap();
    let img = ErofsImage::open(erofs).unwrap();
    let (st, et) = (src.build_tree().unwrap(), img.build_tree().unwrap());
    let mut files = Vec::new();
    walk(&st, "", &mut files);
    assert!(!files.is_empty());
    for (p, s) in files {
        let e = find(&et, &p).unwrap_or_else(|| panic!("{p} missing in erofs"));
        assert_eq!((e.mode, e.uid, e.gid), (s.mode, s.uid, s.gid), "{p} attrs");
        assert_eq!((e.mtime, e.mtime_nsec), (s.mtime, s.mtime_nsec), "{p} mtime");
        assert_eq!(e.selinux, s.selinux, "{p} label");
        if s.mode & 0o170000 == 0o120000 {
            assert_eq!(e.symlink_target, s.symlink_target, "{p} target");
            continue;
        }
        let want = src.read_file(s.id as u32).unwrap();
        let mut got = Vec::new();
        assert_eq!(img.read_file_to(e.id, &mut got).unwrap(), want.len() as u64, "{p} len");
        assert!(got == want, "{p} content (read_file_to)");
        assert!(img.read_file(e.id).unwrap() == want, "{p} content (read_file)");
        assert_eq!(img.file_size(e.id).unwrap(), want.len() as u64);
    }
}

#[test]
fn build_output_identical_to_build_from_tree() {
    let t = tempfile::tempdir().unwrap();
    for (i, f) in TREES.iter().enumerate() {
        let e = t.path().join(format!("t{i}.ext4"));
        f(&e);
        let src = Ext4Image::open(&e).unwrap();
        let o = t.path().join(format!("t{i}.erofs"));
        ErofsBuilder::new().build(&src.build_tree().unwrap(), &src, &o).unwrap();
        assert_eq!(sha_file(&o), ORACLE[i], "tree {i}: build()");
        let o2 = t.path().join(format!("t{i}b.erofs"));
        ErofsBuilder::new()
            .build_from_tree(
                &src.build_tree().unwrap(),
                |id| src.read_file(id as u32),
                |id| src.read_xattrs(id as u32),
                &o2,
            )
            .unwrap();
        assert_eq!(sha_file(&o2), ORACLE[i], "tree {i}: build_from_tree()");
        assert_same_content(&e, &o);
    }
}

#[test]
fn compressed_build_roundtrips() {
    let t = tempfile::tempdir().unwrap();
    for (i, f) in TREES.iter().enumerate() {
        let e = t.path().join(format!("t{i}.ext4"));
        f(&e);
        let o = t.path().join(format!("t{i}.erofs"));
        let mut b = ErofsBuilder::new();
        b.compress = true;
        b.build_from_ext4(&Ext4Image::open(&e).unwrap(), &o).unwrap();
        assert_same_content(&e, &o);
    }
}

/// Our compressed output must be readable by erofs-utils (same rules as the kernel).
#[cfg(target_os = "linux")]
#[test]
fn compressed_build_accepted_by_fsck_erofs() {
    if std::process::Command::new("fsck.erofs").arg("-V").output().is_err() {
        eprintln!("fsck.erofs not installed; skipping");
        return;
    }
    let t = tempfile::tempdir().unwrap();
    for (i, f) in TREES.iter().enumerate() {
        let e = t.path().join(format!("t{i}.ext4"));
        f(&e);
        let o = t.path().join(format!("t{i}.erofs"));
        let mut b = ErofsBuilder::new();
        b.compress = true;
        let src = Ext4Image::open(&e).unwrap();
        b.build_from_ext4(&src, &o).unwrap();
        let x = t.path().join(format!("x{i}"));
        let st = std::process::Command::new("fsck.erofs")
            .arg(format!("--extract={}", x.display()))
            .arg(&o)
            .output()
            .unwrap();
        assert!(st.status.success(), "tree {i}: {}", String::from_utf8_lossy(&st.stderr));
        let mut files = Vec::new();
        let tree = src.build_tree().unwrap();
        walk(&tree, "", &mut files);
        for (p, n) in files {
            if n.mode & 0o170000 == 0o100000 {
                let got = std::fs::read(x.join(&p)).unwrap();
                assert!(got == src.read_file(n.id as u32).unwrap(), "tree {i}: {p} differs after fsck extract");
            }
        }
    }
}

/// mkfs.erofs layouts (inline, plain, compressed, tail-packed) read through read_file_to.
#[cfg(target_os = "linux")]
#[test]
fn read_file_to_matches_read_file() {
    if std::process::Command::new("mkfs.erofs").arg("-V").output().is_err() {
        eprintln!("mkfs.erofs not installed; skipping");
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let files = sample_files();
    let dir = common::staging_dir(t.path(), &files);
    for (k, opts) in [&[][..], &["-zlz4hc"][..], &["-zlz4hc", "-Eztailpacking"][..]].iter().enumerate() {
        let img = t.path().join(format!("m{k}.img"));
        let st = std::process::Command::new("mkfs.erofs")
            .args(*opts)
            .args(["-T0", "--all-root"])
            .arg(&img)
            .arg(&dir)
            .output()
            .unwrap();
        assert!(st.status.success(), "{}", String::from_utf8_lossy(&st.stderr));
        let e = ErofsImage::open(&img).unwrap();
        let tree = e.build_tree().unwrap();
        for (p, want) in &files {
            let n = find(&tree, p).unwrap();
            let mut got = Vec::new();
            e.read_file_to(n.id, &mut got).unwrap();
            assert!(&got == want, "{opts:?} {p} (read_file_to)");
            assert!(&e.read_file(n.id).unwrap() == want, "{opts:?} {p} (read_file)");
        }
    }
}

#[test]
fn big_file_roundtrip_streams() {
    const N: u64 = 200 << 20;
    let t = tempfile::tempdir().unwrap();
    let e = t.path().join("big.ext4");
    let mut c = Ext4Creator::create_in_file(&e, 512 << 20, 1100).unwrap();
    struct Gen(u64, u64);
    impl std::io::Read for Gen {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = (self.1 - self.0).min(buf.len() as u64) as usize;
            for (k, b) in buf[..n].iter_mut().enumerate() {
                // compressible: runs of 64 equal bytes with a slow-moving pattern
                *b = (((self.0 + k as u64) / 64) % 17) as u8;
            }
            self.0 += n as u64;
            Ok(n)
        }
    }
    c.add_file_from_reader(ROOT, "big", N, &mut Gen(0, N), 0o644, 0, 0, 0, Some(CTX)).unwrap();
    let d = c.create_dir(ROOT, "small", 0o755, 0, 0, 0, Some(CTX)).unwrap();
    for i in 0..1000u32 {
        c.add_file(d, &format!("f{i}"), &text((i as usize * 13) % 5000, i), 0o644, 0, 0, 0, Some(CTX)).unwrap();
    }
    c.finish_file().unwrap();

    let src = Ext4Image::open(&e).unwrap();
    let o = t.path().join("big.erofs");
    let mut b = ErofsBuilder::new();
    b.compress = true;
    b.build(&src.build_tree().unwrap(), &src, &o).unwrap();
    assert!(std::fs::metadata(&o).unwrap().len() < N / 4, "big file did not compress");

    let img = ErofsImage::open(&o).unwrap();
    let (st, et) = (src.build_tree().unwrap(), img.build_tree().unwrap());
    let mut files = Vec::new();
    walk(&st, "", &mut files);
    assert_eq!(files.len(), 1001);
    for (p, s) in files {
        let (mut a, mut b) = (HashW(Sha256::new()), HashW(Sha256::new()));
        src.read_file_to(s.id as u32, &mut a).unwrap();
        img.read_file_to(find(&et, &p).unwrap().id, &mut b).unwrap();
        assert_eq!(a.0.finalize(), b.0.finalize(), "{p}");
    }
}

#[test]
fn build_to_unwritable_path_is_io_error() {
    let t = tempfile::tempdir().unwrap();
    let e = t.path().join("a.ext4");
    tree1(&e);
    let src = Ext4Image::open(&e).unwrap();
    let o = t.path().join("missing").join("out.img");
    match ErofsBuilder::new().build(&src.build_tree().unwrap(), &src, &o) {
        Err(FsError::Io(_)) => {}
        other => panic!("expected Io error, got {other:?}"),
    }
    assert!(!o.exists());
}

#[test]
fn spill_file_removed_after_build() {
    let t = tempfile::tempdir().unwrap();
    let e = t.path().join("a.ext4");
    tree1(&e);
    let src = Ext4Image::open(&e).unwrap();
    let outdir = t.path().join("out");
    std::fs::create_dir(&outdir).unwrap();
    let mut b = ErofsBuilder::new();
    b.compress = true;
    b.build(&src.build_tree().unwrap(), &src, &outdir.join("sys.img")).unwrap();
    let names: Vec<_> = std::fs::read_dir(&outdir).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(names, vec![std::ffi::OsString::from("sys.img")]);
}
