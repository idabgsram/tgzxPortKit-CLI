//! Streaming LP super images (lpmake / lpunpack) and sparse random access.

mod common;

use common::{noise, text, CTX};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tgzx_fs::ext4::creator::Ext4Creator;
use tgzx_fs::lp::builder::lpunpack_partition;
use tgzx_fs::lp::{lpmake, lpunpack, LpGroup, LpMakeArgs, LpPartition};
use tgzx_fs::simg::img2simg;
use tgzx_fs::sparse::SparseReader;

const MIB: u64 = 1 << 20;
const PARTS: [(&str, u64); 3] = [("system_a", 8 * MIB), ("vendor_a", 12 * MIB), ("product_a", 4 * MIB)];

fn ext4(path: &Path, size: u64, seed: u32) {
    let mut c = Ext4Creator::new_for_file_count(size, 20).unwrap();
    c.add_file(2, "a.txt", &text(10_000, seed), 0o644, 0, 0, 0, Some(CTX)).unwrap();
    c.add_file(2, "b.bin", &noise(300_000, seed), 0o644, 0, 0, 0, Some(CTX)).unwrap();
    std::fs::write(path, c.finish()).unwrap();
}

/// Three ext4 images (8, 12, 4 MiB) in `dir`; returns name -> path.
fn inputs(dir: &Path) -> HashMap<String, PathBuf> {
    PARTS
        .iter()
        .enumerate()
        .map(|(i, (name, size))| {
            let p = dir.join(format!("{name}.ext4"));
            ext4(&p, *size, i as u32 + 1);
            (name.to_string(), p)
        })
        .collect()
}

fn args(images: HashMap<String, PathBuf>, sparse: bool, group_max: u64) -> LpMakeArgs {
    let mut partitions: Vec<LpPartition> = PARTS
        .iter()
        .map(|(n, s)| LpPartition { name: n.to_string(), readonly: true, size: *s, group: "main_a".into() })
        .collect();
    for (n, _) in PARTS {
        partitions.push(LpPartition {
            name: n.replace("_a", "_b"),
            readonly: true,
            size: 0,
            group: "main_b".into(),
        });
    }
    LpMakeArgs {
        device_size: 64 * MIB,
        metadata_size: 65536,
        metadata_slots: 2,
        sparse,
        virtual_ab: false,
        groups: vec![
            LpGroup { name: "main_a".into(), max_size: group_max },
            LpGroup { name: "main_b".into(), max_size: group_max },
        ],
        partitions,
        images,
        super_name: "super".into(),
    }
}

fn assert_unpacked_equal(out: &Path, images: &HashMap<String, PathBuf>) {
    for (name, _) in PARTS {
        let got = std::fs::read(out.join(format!("{name}.img"))).unwrap();
        assert!(got == std::fs::read(&images[name]).unwrap(), "{name} differs");
        assert!(!out.join(format!("{}.img", name.replace("_a", "_b"))).exists());
    }
}

#[test]
fn lpmake_lpunpack_roundtrip_raw() {
    let t = tempfile::tempdir().unwrap();
    let images = inputs(t.path());
    let sup = t.path().join("super.img");
    lpmake(&args(images.clone(), false, 32 * MIB), &sup).unwrap();
    assert_eq!(std::fs::metadata(&sup).unwrap().len(), 64 * MIB);
    let out = t.path().join("out");
    let mut names = lpunpack(&sup, &out).unwrap();
    names.sort();
    assert_eq!(names, vec!["product_a", "system_a", "vendor_a"]);
    assert_unpacked_equal(&out, &images);
}

#[test]
fn lpmake_sparse_then_lpunpack() {
    let t = tempfile::tempdir().unwrap();
    let images = inputs(t.path());
    let sup = t.path().join("super.simg");
    lpmake(&args(images.clone(), true, 32 * MIB), &sup).unwrap();
    assert!(std::fs::metadata(&sup).unwrap().len() < 40 * MIB);
    let out = t.path().join("out");
    lpunpack(&sup, &out).unwrap();
    assert_unpacked_equal(&out, &images);
    // No raw copy of the super image was left behind next to it or in the output.
    let leftovers: Vec<_> = std::fs::read_dir(&out).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(leftovers.len(), 3);
}

#[test]
fn lpmake_accepts_sparse_inputs() {
    let t = tempfile::tempdir().unwrap();
    let images = inputs(t.path());
    let sparse_images: HashMap<String, PathBuf> = images
        .iter()
        .map(|(n, p)| {
            let s = p.with_extension("simg");
            img2simg(p, &s, 4096).unwrap();
            (n.clone(), s)
        })
        .collect();
    let (a, b) = (t.path().join("raw_in.img"), t.path().join("sparse_in.img"));
    lpmake(&args(images, false, 32 * MIB), &a).unwrap();
    lpmake(&args(sparse_images, false, 32 * MIB), &b).unwrap();
    assert!(std::fs::read(&a).unwrap() == std::fs::read(&b).unwrap());
}

#[test]
fn lpunpack_partition_single() {
    let t = tempfile::tempdir().unwrap();
    let images = inputs(t.path());
    let sup = t.path().join("super.img");
    lpmake(&args(images.clone(), true, 32 * MIB), &sup).unwrap();
    let out = t.path().join("vendor.img");
    let n = lpunpack_partition(&sup, "vendor_a", &out).unwrap();
    assert_eq!(n, 12 * MIB);
    assert!(std::fs::read(&out).unwrap() == std::fs::read(&images["vendor_a"]).unwrap());
    assert!(lpunpack_partition(&sup, "nope", &t.path().join("x.img")).is_err());
}

#[test]
fn lpunpack_truncated_super_is_error() {
    let t = tempfile::tempdir().unwrap();
    let images = inputs(t.path());
    let sup = t.path().join("super.img");
    lpmake(&args(images, false, 32 * MIB), &sup).unwrap();
    // data starts at 1 MiB; system_a is 8 MiB; cut halfway through vendor_a.
    let f = std::fs::OpenOptions::new().write(true).open(&sup).unwrap();
    f.set_len((1 + 8 + 6) * MIB).unwrap();
    drop(f);
    let r = common::no_panic("lpunpack", || lpunpack(&sup, &t.path().join("out")));
    assert!(r.is_err());
}

#[test]
fn lpmake_group_overflow_is_error() {
    let t = tempfile::tempdir().unwrap();
    let images = inputs(t.path());
    let r = lpmake(&args(images, false, 10 * MIB), &t.path().join("super.img"));
    match r {
        Err(e) => assert!(e.to_string().contains("main_a"), "{e}"),
        Ok(()) => panic!("expected group overflow error"),
    }
}

#[test]
fn sparse_reader_random_access() {
    let t = tempfile::tempdir().unwrap();
    let raw = t.path().join("a.ext4");
    ext4(&raw, 8 * MIB, 9);
    let sp = t.path().join("a.simg");
    img2simg(&raw, &sp, 4096).unwrap();
    let want = std::fs::read(&raw).unwrap();

    let mut r = SparseReader::open(&sp).unwrap();
    assert_eq!(r.raw_size(), want.len() as u64);
    let mut offsets: Vec<u64> = vec![0, 1, 4095, 4096, 4097, want.len() as u64 - 1];
    for blk in (0..want.len() as u64 / 4096).step_by(37) {
        offsets.extend([blk * 4096, blk * 4096 + 4000]);
    }
    for off in offsets {
        let len = (10_000u64).min(want.len() as u64 - off) as usize;
        let mut buf = vec![0xEEu8; len];
        r.read_at(off, &mut buf).unwrap();
        assert!(buf == want[off as usize..off as usize + len], "offset {off}");
    }
    let mut past = [0u8; 2];
    assert!(r.read_at(want.len() as u64 - 1, &mut past).is_err());
}

/// Our sparse super must decode with the AOSP simg2img to the same bytes as the raw super.
#[cfg(target_os = "linux")]
#[test]
fn sparse_super_matches_simg2img() {
    if std::process::Command::new("simg2img").output().is_err() {
        eprintln!("simg2img not installed; skipping");
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let images = inputs(t.path());
    let (raw, sp, dec) = (t.path().join("r.img"), t.path().join("s.img"), t.path().join("d.img"));
    lpmake(&args(images.clone(), false, 32 * MIB), &raw).unwrap();
    lpmake(&args(images, true, 32 * MIB), &sp).unwrap();
    let st = std::process::Command::new("simg2img").arg(&sp).arg(&dec).output().unwrap();
    assert!(st.status.success(), "{}", String::from_utf8_lossy(&st.stderr));
    assert!(std::fs::read(&raw).unwrap() == std::fs::read(&dec).unwrap());
}

#[test]
fn lpmake_names_the_super_block_device() {
    let t = tempfile::tempdir().unwrap();
    let sup = t.path().join("super_b.img");
    let mut a = args(inputs(t.path()), false, 32 * MIB);
    a.super_name = "super_b".into();
    lpmake(&a, &sup).unwrap();
    let m = tgzx_fs::lp::open_super_img(&sup).unwrap();
    assert_eq!(m.block_devices.len(), 1);
    assert_eq!(m.block_devices[0].partition_name, "super_b");
}

#[test]
fn lpmake_aligns_every_extent_to_1mib() {
    // Sizes that are 4 KiB multiples but not MiB multiples, as filesystem images are.
    let t = tempfile::tempdir().unwrap();
    let sup = t.path().join("super.img");
    let sizes = [("a", 3 * MIB + 4096), ("b", 5 * 4096), ("c", MIB + 256 * 1024)];
    let a = LpMakeArgs {
        device_size: 32 * MIB,
        metadata_size: 65536,
        metadata_slots: 3,
        sparse: false,
        virtual_ab: false,
        groups: vec![LpGroup { name: "main".into(), max_size: 0 }],
        partitions: sizes
            .iter()
            .map(|(n, s)| LpPartition { name: n.to_string(), readonly: true, size: *s, group: "main".into() })
            .collect(),
        images: HashMap::new(),
        super_name: "super".into(),
    };
    lpmake(&a, &sup).unwrap();
    let m = tgzx_fs::lp::open_super_img(&sup).unwrap();
    assert_eq!(m.extents.len(), 3);
    for (e, (_, s)) in m.extents.iter().zip(sizes) {
        assert_eq!(e.target_data % 2048, 0, "extent at sector {} is not 1 MiB aligned", e.target_data);
        assert_eq!(e.num_sectors * 512, s);
    }
}
