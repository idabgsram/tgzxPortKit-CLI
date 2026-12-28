#![allow(dead_code)]
//! Fixture builders shared by the integration tests. Everything is generated; no firmware.

pub mod fw;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tgzx_fs::erofs::builder::ErofsBuilder;
use tgzx_fs::ext4::creator::Ext4Creator;
use tgzx_fs::ext4::Ext4Image;
use tgzx_fs::FileNode;

pub const CTX: &str = "u:object_r:system_file:s0";

/// Deterministic, poorly compressible bytes.
pub fn noise(len: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2654435761).wrapping_add(1);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

/// Deterministic, compressible text-like bytes.
pub fn text(len: usize, seed: u32) -> Vec<u8> {
    let words = [&b"vendor "[..], b"system ", b"lib64 ", b"hw ", b"android.hardware ", b"\n"];
    let mut out = Vec::with_capacity(len);
    let mut i = seed as usize;
    while out.len() < len {
        out.extend_from_slice(words[i % words.len()]);
        i = i.wrapping_mul(31).wrapping_add(7);
    }
    out.truncate(len);
    out
}

/// The file set used by most fixtures: (path, content).
pub fn sample_files() -> Vec<(String, Vec<u8>)> {
    vec![
        ("empty".into(), vec![]),
        ("one".into(), b"x".to_vec()),
        ("etc/build.prop".into(), text(3000, 1)),
        ("etc/block_4095".into(), text(4095, 2)),
        ("etc/block_4096".into(), noise(4096, 3)),
        ("etc/block_4097".into(), text(4097, 4)),
        ("lib64/libfoo.so".into(), noise(300_000, 5)),
        ("lib64/libbar.so".into(), text(1_000_000, 6)),
        ("app/Big/Big.apk".into(), noise(3 << 20, 7)),
    ]
}

/// Builds a raw ext4 image at `path` containing `files` (dirs created as needed).
pub fn ext4_image(path: &Path, size: u64, files: &[(String, Vec<u8>)]) {
    let mut c = Ext4Creator::new_for_file_count(size, 256).unwrap();
    let mut dirs: HashMap<String, u32> = HashMap::new();
    dirs.insert(String::new(), 2);
    for (p, data) in files {
        let mut parent = String::new();
        let parts: Vec<&str> = p.split('/').collect();
        for d in &parts[..parts.len() - 1] {
            let full = if parent.is_empty() { d.to_string() } else { format!("{parent}/{d}") };
            if !dirs.contains_key(&full) {
                let ino = c.create_dir(dirs[&parent], d, 0o755, 0, 0, 0, Some(CTX)).unwrap();
                dirs.insert(full.clone(), ino);
            }
            parent = full;
        }
        c.add_file(dirs[&parent], parts[parts.len() - 1], data, 0o644, 0, 0, 0, Some(CTX)).unwrap();
    }
    std::fs::write(path, c.finish()).unwrap();
}

/// Builds `files` into a staging dir (for mkfs.erofs) and returns it.
pub fn staging_dir(root: &Path, files: &[(String, Vec<u8>)]) -> PathBuf {
    let dir = root.join("staging");
    for (p, data) in files {
        let f = dir.join(p);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, data).unwrap();
    }
    dir
}

/// EROFS image built with our builder from an ext4 image.
pub fn erofs_from_ext4(ext4: &Path, out: &Path, compress: bool) {
    let src = Ext4Image::open(ext4).unwrap();
    let mut b = ErofsBuilder::new();
    b.compress = compress;
    b.build_from_ext4(&src, out).unwrap();
}

/// Finds a node by slash-separated path below `root`.
pub fn find<'a>(root: &'a FileNode, path: &str) -> Option<&'a FileNode> {
    let mut cur = root;
    for part in path.split('/') {
        cur = cur.children.iter().find(|c| c.name == part)?;
    }
    Some(cur)
}

/// Runs `f` and fails the test if it panics.
pub fn no_panic<T>(what: &str, f: impl FnOnce() -> T + std::panic::UnwindSafe) -> T {
    match std::panic::catch_unwind(f) {
        Ok(v) => v,
        Err(_) => panic!("{what} panicked instead of returning an error"),
    }
}
