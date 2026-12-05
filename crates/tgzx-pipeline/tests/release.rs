//! Release stage: block OTA data, updater script, packages and post-build scripts.

mod common;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use common::*;
use tgzx_pipeline::recipe::load;
use tgzx_pipeline::release::{finish, img2sdat, op_list, updater_script, FinishOptions, OtaPart};
use tgzx_pipeline::PError;

const BS: usize = 4096;

/// 3000 blocks: data in 0..10, 100..1500 and 2999, zeros elsewhere.
fn sample_image(p: &Path) -> Vec<u8> {
    let mut b = vec![0u8; BS * 3000];
    for i in (0..10).chain(100..1500).chain([2999]) {
        b[i * BS..i * BS + 8].copy_from_slice(format!("blk{i:05}").as_bytes());
    }
    std::fs::write(p, &b).unwrap();
    b
}

/// "2k,a0,b0,..." -> [(a0,b0), ...]
fn ranges(s: &str) -> Vec<(usize, usize)> {
    let v: Vec<usize> = s.split(',').map(|x| x.parse().unwrap()).collect();
    assert_eq!(v[0], v.len() - 1, "range count in {s}");
    v[1..].chunks(2).map(|c| (c[0], c[1])).collect()
}

/// What a recovery's block_image_update writes for a full (new/zero only) transfer list.
fn apply(list: &str, new_dat: &[u8], blocks: usize) -> Vec<u8> {
    let mut img = vec![0xAAu8; blocks * BS];
    let mut lines = list.lines();
    assert_eq!(lines.next(), Some("4"));
    let total: usize = lines.next().unwrap().parse().unwrap();
    assert_eq!((lines.next(), lines.next()), (Some("0"), Some("0")));
    let (mut pos, mut written) = (0, 0);
    for l in lines {
        let (cmd, arg) = l.split_once(' ').unwrap();
        for (a, b) in ranges(arg) {
            for blk in a..b {
                let dst = &mut img[blk * BS..(blk + 1) * BS];
                match cmd {
                    "new" => {
                        dst.copy_from_slice(&new_dat[pos..pos + BS]);
                        pos += BS;
                    }
                    "zero" => dst.fill(0),
                    _ => panic!("unexpected command {cmd}"),
                }
                written += 1;
            }
        }
    }
    assert_eq!(pos, new_dat.len(), "all of new.dat is used");
    assert_eq!(written, total, "header block count");
    img
}

#[test]
fn img2sdat_rebuilds_the_image() {
    let t = tempfile::tempdir().unwrap();
    let img = t.path().join("t.img");
    let want = sample_image(&img);
    let mut new_dat = Vec::new();
    let list = img2sdat(&img, &mut new_dat).unwrap();
    assert_eq!(new_dat.len(), 1411 * BS, "only blocks holding data go to new.dat");
    assert_eq!(apply(&list, &new_dat, 3000), want);
    for l in list.lines().skip(4) {
        let (cmd, arg) = l.split_once(' ').unwrap();
        if cmd == "new" {
            let n: usize = ranges(arg).iter().map(|(a, b)| b - a).sum();
            assert!(n <= 1024, "new commands are split for progress: {l}");
        }
    }
}

#[test]
fn img2sdat_refuses_a_partial_block() {
    let t = tempfile::tempdir().unwrap();
    let img = t.path().join("odd.img");
    std::fs::write(&img, vec![1u8; BS + 1]).unwrap();
    assert!(img2sdat(&img, &mut Vec::new()).is_err());
}

#[test]
fn op_list_adds_every_partition_to_one_group() {
    let parts = [OtaPart { name: "product".into(), size: 4096 }, OtaPart { name: "system".into(), size: 8192 }];
    assert_eq!(
        op_list(&parts, 1 << 30),
        "# Remove all existing dynamic partitions and groups before applying full OTA\n\
         remove_all_groups\n\
         # Add group tgzx_dynamic_partitions with maximum size 1073741824\n\
         add_group tgzx_dynamic_partitions 1073741824\n\
         # Add partition product to group tgzx_dynamic_partitions\n\
         add product tgzx_dynamic_partitions\n\
         # Grow partition product from 0 to 4096\n\
         resize product 4096\n\
         # Add partition system to group tgzx_dynamic_partitions\n\
         add system tgzx_dynamic_partitions\n\
         # Grow partition system from 0 to 8192\n\
         resize system 8192"
    );
}

#[test]
fn updater_script_checks_model_and_slot_then_patches() {
    let s = updater_script(
        &["A75".into(), "A75 Elegance".into()],
        "rom",
        "dev",
        "05/12/2026",
        &["product".into(), "system".into()],
        &[("boot.img".into(), "boot".into())],
    );
    assert!(s.contains(
        "(getprop(\"ro.product.model\") == \"A75\" || getprop(\"ro.product.model\") == \"A75 Elegance\") || \
         abort(\"E3004: This package is for \\\"A75,A75 Elegance\\\" model; this is a \\\"\" + getprop(\"ro.product.model\") + \"\\\".\");"
    ), "{s}");
    assert!(s.contains("(getprop(\"ro.boot.slot_suffix\") == \"_a\") || abort("));
    assert!(s.contains("ui_print(\"Flashing rom for dev\");"));
    assert!(s.contains("ui_print(\"Build 05/12/2026\");"));
    let upd = s.find("assert(update_dynamic_partitions(package_extract_file(\"dynamic_partitions_op_list\")));").unwrap();
    let p = s.find("block_image_update(map_partition(\"product\"), package_extract_file(\"product.transfer.list\"), \"product.image.7z\", \"product.patch.dat\") ||").unwrap();
    let y = s.find("block_image_update(map_partition(\"system\")").unwrap();
    let extra = s.find("package_extract_file(\"boot.img\", \"/dev/block/by-name/boot\");").unwrap();
    assert!(upd < p && p < y && y < extra, "order");
    assert!(s.ends_with("ui_print(\"Take a time to visit t.me/tgzxupdates later :D\");"));
}

const REL_DEV: &str = "DEVICE_BUILD_OUTPUT=dynamic_zip\nDEVICE_ASSERT_MODEL=A75\nDEVICE_SUPER_SIZE=268435456\n";

/// Recipe fixture with the release template and built images of 2 partitions.
fn release_fixture(t: &Path, device_extra: &str, build_type: &str) -> (tgzx_pipeline::Recipe, BTreeMap<String, PathBuf>, PathBuf) {
    let res = recipe(t, SRC_CFG, &format!("{DEV_CFG}{device_extra}"));
    write(&res.join("common/global/release/dynamic_zip/META-INF/com/google/android/update-binary"), "bin");
    let (r, _) = load(&res, "rom", "dev", build_type, &t.join("work/inputs")).unwrap();
    let out = t.join("work/out/rom_dev_out");
    let mut imgs = BTreeMap::new();
    for (p, n) in [("system", 6), ("product", 2)] {
        let f = out.join(format!("images/{p}.img"));
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        let mut b = vec![0u8; BS * n];
        b[..4].copy_from_slice(&p.as_bytes()[..4]);
        std::fs::write(&f, b).unwrap();
        imgs.insert(p.to_string(), f);
    }
    (r, imgs, out)
}

fn opts(t: &Path) -> FinishOptions {
    FinishOptions { tools: t.join("tools"), date: "05/12/2026".into(), project: "rom_dev_release".into() }
}

fn zip_names(z: &Path) -> Vec<String> {
    let a = zip::ZipArchive::new(std::fs::File::open(z).unwrap()).unwrap();
    let mut v: Vec<String> = a.file_names().map(String::from).collect();
    v.sort();
    v
}

fn zip_read(z: &Path, name: &str) -> Vec<u8> {
    let mut a = zip::ZipArchive::new(std::fs::File::open(z).unwrap()).unwrap();
    let mut b = Vec::new();
    a.by_name(name).unwrap().read_to_end(&mut b).unwrap();
    b
}

#[test]
fn release_dynamic_zip_package() {
    let t = tempfile::tempdir().unwrap();
    let (r, imgs, out) = release_fixture(t.path(), REL_DEV, "release");
    let dz = r.device_dir.join("release/dynamic_zip");
    write(&dz.join("images/boot.img"), "boot");
    write(&dz.join("config"), "# image file = partition name\nboot.img=boot\n");
    let rep = finish(&r, &imgs, &out, &opts(t.path())).unwrap();
    let z = out.join("rom_dev_release_ota.zip");
    assert_eq!(rep.packages, vec![z.clone()]);
    let names = zip_names(&z);
    for n in [
        "META-INF/com/google/android/update-binary",
        "META-INF/com/google/android/updater-script",
        "dynamic_partitions_op_list",
        "boot.img",
        "system.transfer.list",
        "system.image.7z",
        "system.patch.dat",
        "product.transfer.list",
        "product.image.7z",
    ] {
        assert!(names.iter().any(|x| x == n), "{n} missing from {names:?}");
    }
    assert!(!names.iter().any(|x| x.ends_with(".new.dat")), "{names:?}");
    // the brotli stream holds the data blocks of system.img
    let br = zip_read(&z, "system.image.7z");
    let mut dat = Vec::new();
    brotli::Decompressor::new(&br[..], 4096).read_to_end(&mut dat).unwrap();
    let list = String::from_utf8(zip_read(&z, "system.transfer.list")).unwrap();
    assert_eq!(apply(&list, &dat, 6), std::fs::read(&imgs["system"]).unwrap());
    let ops = String::from_utf8(zip_read(&z, "dynamic_partitions_op_list")).unwrap();
    assert!(ops.find("add product ").unwrap() < ops.find("add system ").unwrap(), "super order");
    assert!(ops.contains(&format!("resize system {}", 6 * BS)));
    let us = String::from_utf8(zip_read(&z, "META-INF/com/google/android/updater-script")).unwrap();
    assert!(us.contains("package_extract_file(\"boot.img\", \"/dev/block/by-name/boot\");"));
    assert!(!out.join("rom_dev_out").exists() && !out.join("ota").exists(), "staging dir removed");
}

#[test]
fn release_super_zip_package() {
    let t = tempfile::tempdir().unwrap();
    let (r, imgs, out) = release_fixture(t.path(), "DEVICE_BUILD_OUTPUT=super_zip\n", "release");
    write(&r.device_dir.join("release/super_zip/Readme.txt"), "flash me");
    write(&out.join("super.img"), "super");
    let rep = finish(&r, &imgs, &out, &opts(t.path())).unwrap();
    let z = out.join("rom_dev_release.zip");
    assert_eq!(rep.packages, vec![z.clone()]);
    let names = zip_names(&z);
    for n in ["Readme.txt", "super.img", "images/system.img"] {
        assert!(names.iter().any(|x| x == n), "{n} missing from {names:?}");
    }
    assert!(!names.iter().any(|x| x.ends_with(".zip")), "{names:?}");
}

#[test]
fn debug_build_makes_no_package() {
    let t = tempfile::tempdir().unwrap();
    let (r, imgs, out) = release_fixture(t.path(), REL_DEV, "debug");
    let rep = finish(&r, &imgs, &out, &opts(t.path())).unwrap();
    assert!(rep.packages.is_empty());
}

#[test]
fn debug_public_build_makes_the_super_zip() {
    let t = tempfile::tempdir().unwrap();
    let (r, imgs, out) = release_fixture(t.path(), "DEVICE_BUILD_OUTPUT=super_zip\n", "debug_public");
    let rep = finish(&r, &imgs, &out, &opts(t.path())).unwrap();
    assert_eq!(rep.packages, vec![out.join("rom_dev_release.zip")]);
}

#[test]
fn post_build_scripts_run_with_old_arguments() {
    let t = tempfile::tempdir().unwrap();
    let (r, imgs, out) = release_fixture(t.path(), "", "debug");
    write(
        &r.source_dir.join("post-build.dev.sh"),
        "echo \"$4 $3\" > $1/$2/src.txt\n",
    );
    write(&r.device_dir.join("post-build.sh"), "cp $1/$2/src.txt $1/$2/dev.txt\necho $4 >> $1/$2/dev.txt\n");
    let rep = finish(&r, &imgs, &out, &opts(t.path())).unwrap();
    assert_eq!(rep.scripts, 2);
    let src = std::fs::read_to_string(out.join("src.txt")).unwrap();
    assert_eq!(src.trim(), format!("debug {}", r.source_dir.display()));
    let dev = std::fs::read_to_string(out.join("dev.txt")).unwrap();
    assert_eq!(dev.lines().collect::<Vec<_>>(), vec![src.trim(), "debug"], "source script runs first");
}

#[test]
fn failing_post_build_script_stops_the_release() {
    let t = tempfile::tempdir().unwrap();
    let (r, imgs, out) = release_fixture(t.path(), REL_DEV, "release");
    write(&r.device_dir.join("post-build.sh"), "exit 4\n");
    match finish(&r, &imgs, &out, &opts(t.path())) {
        Err(PError::Script { message, .. }) => assert!(message.contains("status 4"), "{message}"),
        other => panic!("{:?}", other.map(|_| ())),
    }
    assert!(!out.join("rom_dev_release_ota.zip").exists());
}

#[test]
fn dynamic_zip_too_big_for_super_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let (mut r, imgs, out) = release_fixture(t.path(), REL_DEV, "release");
    r.device_cfg.insert("DEVICE_SUPER_SIZE".into(), "4096".into());
    match finish(&r, &imgs, &out, &opts(t.path())) {
        Err(PError::Config(m)) => assert!(m.contains("DEVICE_SUPER_SIZE"), "{m}"),
        other => panic!("{:?}", other.map(|_| ())),
    }
}
