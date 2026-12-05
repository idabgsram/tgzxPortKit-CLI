//! Firmware containers as recipe inputs: Samsung AP tar(.md5) with lz4 images, zips,
//! payload.bin.

mod common;
use std::io::Write;
use std::path::Path;

use common::*;
use tgzx_pipeline::firmware::{extract_member, kind, members, Kind};
use tgzx_pipeline::recipe::load;

/// ustar entry header + data, padded to 512.
fn tar_entry(name: &str, data: &[u8]) -> Vec<u8> {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..108].copy_from_slice(b"0000644\0");
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(b"0000000\0");
    h[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
    h[136..148].copy_from_slice(b"00000000000\0");
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|&b| b as u32).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut v = h.to_vec();
    v.extend_from_slice(data);
    v.resize(v.len().div_ceil(512) * 512, 0);
    v
}

/// tar of `files`, with the md5 line Samsung appends for `.tar.md5`.
fn tar_md5(files: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut v = Vec::new();
    for (n, d) in files {
        v.extend(tar_entry(n, d));
    }
    v.extend([0u8; 1024]);
    v.extend(b"0123456789abcdef0123456789abcdef  AP_TEST.tar\n");
    v
}

fn lz4(data: &[u8]) -> Vec<u8> {
    let mut e = lz4_flex::frame::FrameEncoder::new(Vec::new());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn zip_of(files: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (n, d) in files {
        w.start_file(*n, zip::write::SimpleFileOptions::default()).unwrap();
        w.write_all(d).unwrap();
    }
    w.finish().unwrap().into_inner()
}

/// The fixture's source super image, removed from the recipe; config points at `image_file`.
fn take_source_super(res: &Path, image_file: &str) -> Vec<u8> {
    let p = res.join("sources/rom/images/super.img");
    let b = std::fs::read(&p).unwrap();
    std::fs::remove_file(&p).unwrap();
    write(&res.join("sources/rom/config"), &SRC_CFG.replace("SOURCE_IMAGE_FILE=super.img", &format!("SOURCE_IMAGE_FILE={image_file}")));
    b
}

fn system_has_src_apk(img: &Path) -> bool {
    let root = tgzx_fs::ext4::Ext4Image::open(img).unwrap().build_tree().unwrap();
    let sys = root.children.iter().find(|c| c.name == "system").unwrap();
    let app = sys.children.iter().find(|c| c.name == "app").unwrap();
    app.children.iter().any(|c| c.name == "Src.apk")
}

#[test]
fn kinds_by_magic() {
    let t = tempfile::tempdir().unwrap();
    let res = recipe(t.path(), SRC_CFG, DEV_CFG);
    let sup = res.join("sources/rom/images/super.img");
    assert_eq!(kind(&sup).unwrap(), Kind::Super, "sparse super");
    let cases: [(&str, Vec<u8>, Kind); 3] = [
        ("a.tar.md5", tar_md5(&[("x", b"x".to_vec())]), Kind::Tar),
        ("a.zip", zip_of(&[("x", b"x".to_vec())]), Kind::Zip),
        ("a.lz4", lz4(b"hello"), Kind::Lz4),
    ];
    for (n, d, k) in cases {
        let p = t.path().join(n);
        std::fs::write(&p, d).unwrap();
        assert_eq!(kind(&p).unwrap(), k, "{n}");
    }
}

#[test]
fn tar_member_lz4_is_decompressed() {
    let t = tempfile::tempdir().unwrap();
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let ap = t.path().join("AP.tar.md5");
    std::fs::write(&ap, tar_md5(&[("boot.img.lz4", lz4(b"boot")), ("super.img.lz4", lz4(&data))])).unwrap();
    assert_eq!(members(&ap).unwrap(), vec!["boot.img.lz4", "super.img.lz4"]);
    let out = t.path().join("super.img");
    extract_member(&ap, "super.img.lz4", &out).unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), data);
}

#[test]
fn source_from_samsung_ap_tar() {
    let t = tempfile::tempdir().unwrap();
    let res = recipe(t.path(), SRC_CFG, DEV_CFG);
    let sup = take_source_super(&res, "AP_TEST.tar.md5");
    std::fs::write(res.join("sources/rom/images/AP_TEST.tar.md5"), tar_md5(&[("super.img.lz4", lz4(&sup))])).unwrap();
    let (r, i) = load(&res, "rom", "dev", "debug", &t.path().join("work/inputs")).unwrap();
    assert_eq!(r.sdk, 36);
    assert!(system_has_src_apk(&i.source["system"]));
    assert!(i.source["product"].is_file() && i.source["vendor"].is_file());
}

#[test]
fn source_from_zip_holding_the_ap_tar() {
    let t = tempfile::tempdir().unwrap();
    let res = recipe(t.path(), SRC_CFG, DEV_CFG);
    let sup = take_source_super(&res, "fw.zip");
    let ap = tar_md5(&[("super.img.lz4", lz4(&sup))]);
    std::fs::write(
        res.join("sources/rom/images/fw.zip"),
        zip_of(&[("BL_TEST.tar.md5", tar_md5(&[("lk.img", b"lk".to_vec())])), ("AP_TEST.tar.md5", ap)]),
    )
    .unwrap();
    let (_, i) = load(&res, "rom", "dev", "debug", &t.path().join("work/inputs")).unwrap();
    assert!(system_has_src_apk(&i.source["system"]));
}

/// The fixture's source partitions as plain images (unpacked from its super).
fn source_images(res: &Path, dir: &Path) -> Vec<(String, std::path::PathBuf)> {
    let sup = res.join("sources/rom/images/super.img");
    std::fs::create_dir_all(dir).unwrap();
    ["system", "product", "vendor"]
        .iter()
        .map(|p| {
            let o = dir.join(format!("{p}.img"));
            tgzx_fs::lp::lpunpack_partition(&sup, p, &o).unwrap();
            (p.to_string(), o)
        })
        .collect()
}

fn payload(parts: &[(String, std::path::PathBuf)], out: &Path) {
    let inputs = parts
        .iter()
        .map(|(n, p)| tgzx_fs::payload::writer::PartitionInput { name: n.clone(), image_path: p, filesystem_type: None })
        .collect();
    tgzx_fs::payload::writer::PayloadWriter::new(inputs).write_to_path(out).unwrap();
}

#[test]
fn source_from_payload_bin_next_to_a_missing_super() {
    let t = tempfile::tempdir().unwrap();
    let res = recipe(t.path(), SRC_CFG, DEV_CFG);
    let parts = source_images(&res, &t.path().join("parts"));
    take_source_super(&res, "super.img");
    payload(&parts, &res.join("sources/rom/images/payload.bin"));
    let (_, i) = load(&res, "rom", "dev", "debug", &t.path().join("work/inputs")).unwrap();
    assert!(system_has_src_apk(&i.source["system"]));
    assert_eq!(std::fs::read(&i.source["vendor"]).unwrap(), std::fs::read(&parts[2].1).unwrap());
}

#[test]
fn source_from_ota_zip() {
    let t = tempfile::tempdir().unwrap();
    let res = recipe(t.path(), SRC_CFG, DEV_CFG);
    let parts = source_images(&res, &t.path().join("parts"));
    take_source_super(&res, "ota.zip");
    let pl = t.path().join("payload.bin");
    payload(&parts, &pl);
    std::fs::write(
        res.join("sources/rom/images/ota.zip"),
        zip_of(&[("payload_properties.txt", b"FILE_HASH=x\n".to_vec()), ("payload.bin", std::fs::read(&pl).unwrap())]),
    )
    .unwrap();
    let (_, i) = load(&res, "rom", "dev", "debug", &t.path().join("work/inputs")).unwrap();
    assert!(system_has_src_apk(&i.source["system"]));
}

#[test]
fn partition_images_inside_a_zip() {
    let t = tempfile::tempdir().unwrap();
    let res = recipe(t.path(), SRC_CFG, DEV_CFG);
    let parts = source_images(&res, &t.path().join("parts"));
    take_source_super(&res, "images.zip");
    let files: Vec<(&str, Vec<u8>)> = vec![
        ("system.img", std::fs::read(&parts[0].1).unwrap()),
        ("product.img", std::fs::read(&parts[1].1).unwrap()),
        ("vendor.img.lz4", lz4(&std::fs::read(&parts[2].1).unwrap())),
    ];
    std::fs::write(res.join("sources/rom/images/images.zip"), zip_of(&files)).unwrap();
    let (_, i) = load(&res, "rom", "dev", "debug", &t.path().join("work/inputs")).unwrap();
    assert!(system_has_src_apk(&i.source["system"]));
    assert_eq!(std::fs::read(&i.source["vendor"]).unwrap(), std::fs::read(&parts[2].1).unwrap());
}
