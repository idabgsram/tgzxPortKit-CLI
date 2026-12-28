//! Treble devices with flat (non-dynamic) partitions: block OTA and Samsung firmware
//! inputs, fixed partition sizes, the flat zip and the legacy SELinux layout.

mod common;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use common::*;
use tgzx_pipeline::images::selinux_check;
use tgzx_pipeline::make::{make, MakeOptions};
use tgzx_pipeline::recipe::read_image_file;
use tgzx_pipeline::release::{flat_updater_script, rebuild_from_ota, write_block_ota, FlatScript, NewData};
use tgzx_pipeline::stage::Layout;
use tgzx_pipeline::{Inputs, PError};
use tgzx_fs::bootimg::BootImage;
use tgzx_fs::cpio::{read_ramdisk, write_ramdisk, CpioEntry, Compression};

const PART_SIZE: u64 = 32 << 20;

/// gzip cpio ramdisk holding `files` (path -> content, mode 0644).
fn ramdisk(files: &[(&str, &[u8])]) -> Vec<u8> {
    let entries: Vec<CpioEntry> = files
        .iter()
        .map(|(p, d)| CpioEntry { path: p.to_string(), mode: 0o100644, uid: 0, gid: 0, mtime: 1, rdev_major: 0, rdev_minor: 0, data: d.to_vec() })
        .collect();
    write_ramdisk(&entries, Compression::Gzip).unwrap()
}

/// Boot image header v0, page size 2048.
fn boot_v0(kernel: &[u8], rd: &[u8], cmdline: &str) -> Vec<u8> {
    let page = 2048usize;
    let mut h = vec![0u8; page];
    h[..8].copy_from_slice(b"ANDROID!");
    let words = [kernel.len() as u32, 0x8000, rd.len() as u32, 0x0100_0000, 0, 0x00f0_0000, 0x100, page as u32, 0, 0];
    for (i, w) in words.iter().enumerate() {
        h[8 + i * 4..12 + i * 4].copy_from_slice(&w.to_le_bytes());
    }
    h[64..64 + cmdline.len()].copy_from_slice(cmdline.as_bytes());
    let mut v = h;
    for part in [kernel, rd] {
        v.extend_from_slice(part);
        v.resize(v.len().div_ceil(page) * page, 0);
    }
    v
}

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

fn tar_md5(files: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut v = Vec::new();
    for (n, d) in files {
        v.extend(tar_entry(n, d));
    }
    v.extend([0u8; 1024]);
    v.extend(b"0123456789abcdef0123456789abcdef  X.tar\n");
    v
}

fn lz4(data: &[u8]) -> Vec<u8> {
    let mut e = lz4_flex::frame::FrameEncoder::new(Vec::new());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn zip_of(path: &Path, files: &[(&str, Vec<u8>)]) {
    let mut w = zip::ZipWriter::new(std::fs::File::create(path).unwrap());
    for (n, d) in files {
        w.start_file(*n, zip::write::SimpleFileOptions::default()).unwrap();
        w.write_all(d).unwrap();
    }
    w.finish().unwrap();
}

/// `(name, bytes)` entries of a block OTA for `img` (`<name>.transfer.list` and
/// `<name>.new.dat.br`), like a MIUI full ROM zip.
fn block_ota(img: &Path, name: &str, scratch: &Path) -> Vec<(String, Vec<u8>)> {
    std::fs::create_dir_all(scratch).unwrap();
    write_block_ota(img, scratch, name, &NewData::Br).unwrap();
    ["transfer.list", "new.dat.br", "patch.dat"]
        .iter()
        .map(|e| {
            let n = format!("{name}.{e}");
            let d = std::fs::read(scratch.join(&n)).unwrap();
            (n, d)
        })
        .collect()
}

pub const SRC_FLAT: &str = "SOURCE_MAKE_FILE=system,odm\nSOURCE_COPY_IMAGE=system\nSOURCE_IMAGE_FILE=fw.zip\nSOURCE_AB_SLOT=false\nSOURCE_SYSTEM_AS_ROOT=false\n";
pub const DEV_FLAT: &str = "DEVICE_MAKE_FILE=system,vendor\nDEVICE_USE_IMAGE=vendor\nDEVICE_AB_SLOT=false\nDEVICE_SUPER_IMAGE=false\nDEVICE_SYSTEM_AS_ROOT=false\nDEVICE_IMAGE_FILE=miui.zip\nDEVICE_PARTITION_SYSTEM_SIZE=33554432\nDEVICE_PARTITION_VENDOR_SIZE=33554432\nDEVICE_IMAGE_OUTPUT_FILESYSTEM=ext4\nDEVICE_IMAGE_RELEASE_OUTPUT_FILESYSTEM=ext4\nDEVICE_BUILD_OUTPUT=flat_zip\nDEVICE_ASSERT_DEVICE=whyred\nDEVICE_RELEASE_NEW_DATA_FORMAT=br\nDEVICE_GLOBAL_SCRIPTS=false\n";

/// resources/ with a Samsung-style source (`fw.zip`: AP tar with `system.img.ext4.lz4`, CSC
/// tar with `odm.img.ext4.lz4`) and a MIUI-style sdk28 target (`miui.zip`: block OTA of
/// system and vendor). `sar_source` puts the source system under `system/`.
fn flat_recipe(root: &Path, src_cfg: &str, dev_cfg: &str, sar_source: bool) -> PathBuf {
    let res = root.join("resources");
    let fx = root.join("fx");
    std::fs::create_dir_all(&fx).unwrap();
    let prop = "ro.build.version.sdk=28\nro.build.version.release=9\n";
    let sys = fx.join("sys.img");
    if sar_source {
        ext4(&sys, &[("init", b"init"), ("system/build.prop", prop.as_bytes()), ("system/app/Src.apk", b"src")]);
    } else {
        ext4(&sys, &[("build.prop", prop.as_bytes()), ("app/Src.apk", b"src")]);
    }
    let odm = fx.join("odm.img");
    ext4(&odm, &[("etc/omc.conf", b"omc")]);
    let src_dir = res.join("sources/rom");
    write(&src_dir.join("config"), src_cfg);
    std::fs::create_dir_all(src_dir.join("images")).unwrap();
    let sboot = boot_v0(b"samsung-kernel", &ramdisk(&[("init.rc", b"samsung"), ("init.samsung.rc", b"svc")]), "console=null");
    let ap = tar_md5(&[("boot.img.lz4", lz4(&sboot)), ("system.img.ext4.lz4", lz4(&std::fs::read(&sys).unwrap()))]);
    let csc = tar_md5(&[("odm.img.ext4.lz4", lz4(&std::fs::read(&odm).unwrap()))]);
    zip_of(
        &src_dir.join("images/fw.zip"),
        &[("AP_TEST_meta_OS9.tar.md5", ap), ("BL_TEST.tar.md5", tar_md5(&[])), ("CSC_OMC_TEST.tar.md5", csc)],
    );

    let tsys = fx.join("tsys.img");
    ext4(&tsys, &[("build.prop", b"ro.build.version.sdk=28\n"), ("bin/install-recovery.sh", b"x")]);
    let tven = fx.join("tven.img");
    ext4(&tven, &[("build.prop", b"ro.vendor.build.fingerprint=xiaomi/whyred\n"), ("etc/selinux/plat_sepolicy_vers.txt", b"28.0\n")]);
    let dev_dir = res.join("base_devices/sdk28/dev");
    write(&dev_dir.join("config"), dev_cfg);
    std::fs::create_dir_all(dev_dir.join("images")).unwrap();
    let mut entries = block_ota(&tsys, "system", &fx.join("ota"));
    entries.extend(block_ota(&tven, "vendor", &fx.join("ota")));
    let tboot = boot_v0(b"miui-kernel", &ramdisk(&[("init.rc", b"miui"), ("fstab.qcom", b"/system ext4 verify")]), "console=ttyMSM0");
    entries.push(("boot.img".into(), tboot));
    let refs: Vec<(&str, Vec<u8>)> = entries.iter().map(|(n, d)| (n.as_str(), d.clone())).collect();
    zip_of(&dev_dir.join("images/miui.zip"), &refs);

    let tpl = res.join("common/global/release/dynamic_zip/META-INF/com/google/android/update-binary");
    write(&tpl, "ELF");
    // must not run: DEVICE_GLOBAL_SCRIPTS=false
    write(&res.join("common/global/system.sh"), "echo global > \"$1/global.txt\"\n");
    res
}

fn opts(t: &Path, res: PathBuf, build_type: &str) -> MakeOptions {
    MakeOptions {
        resources: res,
        rom: "rom".into(),
        device: "dev".into(),
        build_type: build_type.into(),
        work: t.join("work"),
        tools: t.join("tools"),
        keep_work: false,
        tbp_key: None,
        adb_keys: None,
        reodex: None,
    }
}

fn zip_text(zip: &Path, name: &str) -> String {
    let mut a = zip::ZipArchive::new(std::fs::File::open(zip).unwrap()).unwrap();
    let mut s = String::new();
    a.by_name(name).unwrap().read_to_string(&mut s).unwrap();
    s
}

#[test]
fn flat_debug_build_from_samsung_and_block_ota_inputs() {
    let t = tempfile::tempdir().unwrap();
    let res = flat_recipe(t.path(), SRC_FLAT, DEV_FLAT, false);
    write(&res.join("sources/rom/system.sh"), "echo ported > \"$1/ported.txt\"\n");
    let rep = make(&opts(t.path(), res, "debug"), &mut |_| {}).unwrap();
    assert_eq!(rep.sdk, 28);
    assert!(rep.super_img.is_none(), "flat targets have no super");
    assert_eq!(rep.images.keys().cloned().collect::<Vec<_>>(), ["system", "vendor"]);
    for img in rep.images.values() {
        assert_eq!(std::fs::metadata(img).unwrap().len(), PART_SIZE, "fixed partition size");
    }
    let sys = &rep.images["system"];
    assert_eq!(read_image_file(sys, "app/Src.apk").unwrap().unwrap(), b"src");
    assert_eq!(read_image_file(sys, "ported.txt").unwrap().unwrap(), b"ported\n");
    assert!(read_image_file(sys, "global.txt").unwrap().is_none(), "global scripts skipped");
    assert_eq!(read_image_file(&rep.images["vendor"], "etc/selinux/plat_sepolicy_vers.txt").unwrap().unwrap(), b"28.0\n");

    assert_eq!(rep.packages.len(), 1, "debug builds get the flat zip too");
    let z = &rep.packages[0];
    assert!(z.to_string_lossy().ends_with("_dev_debug_flat.zip"), "{}", z.display());
    let us = zip_text(z, "META-INF/com/google/android/updater-script");
    assert!(us.contains("getprop(\"ro.product.device\") == \"whyred\""), "{us}");
    assert!(us.contains("block_image_update(\"/dev/block/bootdevice/by-name/system\", package_extract_file(\"system.transfer.list\"), \"system.new.dat.br\""), "{us}");
    assert!(us.contains("ifelse(is_mounted(\"/vendor\"), unmount(\"/vendor\"));"), "{us}");
    assert!(!us.contains("update_dynamic_partitions"), "{us}");
    for (p, img) in &rep.images {
        let back = t.path().join(format!("{p}.back"));
        rebuild_from_ota(z, p, None, &back).unwrap();
        assert_eq!(std::fs::read(&back).unwrap(), std::fs::read(img).unwrap(), "{p} round trip");
    }
}

#[test]
fn samsung_csc_tar_provides_odm() {
    let t = tempfile::tempdir().unwrap();
    let res = flat_recipe(t.path(), SRC_FLAT, DEV_FLAT, false);
    let (_, inp) = tgzx_pipeline::load(&res, "rom", "dev", "debug", &t.path().join("in")).unwrap();
    let odm = &inp.source["odm"];
    assert_eq!(read_image_file(odm, "etc/omc.conf").unwrap().unwrap(), b"omc");
    assert!(inp.target.contains_key("system") && inp.target.contains_key("vendor"));
}

#[test]
fn system_as_root_source_on_a_legacy_target_takes_its_system_dir() {
    let t = tempfile::tempdir().unwrap();
    let src = SRC_FLAT.replace("SOURCE_SYSTEM_AS_ROOT=false", "SOURCE_SYSTEM_AS_ROOT=true");
    let res = flat_recipe(t.path(), &src, DEV_FLAT, true);
    let rep = make(&opts(t.path(), res, "debug"), &mut |_| {}).unwrap();
    let sys = &rep.images["system"];
    assert_eq!(read_image_file(sys, "app/Src.apk").unwrap().unwrap(), b"src");
    assert!(read_image_file(sys, "init").unwrap().is_none(), "root dir of the source left out");
}

#[test]
fn partition_over_its_fixed_size_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let dev = DEV_FLAT.replace("DEVICE_PARTITION_SYSTEM_SIZE=33554432", "DEVICE_PARTITION_SYSTEM_SIZE=4096");
    let res = flat_recipe(t.path(), SRC_FLAT, &dev, false);
    let e = make(&opts(t.path(), res, "debug"), &mut |_| {}).unwrap_err();
    assert!(matches!(&e, PError::Config(m) if m.contains("DEVICE_PARTITION_SYSTEM_SIZE")), "{e}");
}

#[test]
fn bad_fixed_size_and_bad_partition_map_are_refused_early() {
    let t = tempfile::tempdir().unwrap();
    let dev = DEV_FLAT.replace("DEVICE_PARTITION_SYSTEM_SIZE=33554432", "DEVICE_PARTITION_SYSTEM_SIZE=1000");
    let res = flat_recipe(t.path(), SRC_FLAT, &dev, false);
    let e = make(&opts(t.path(), res, "debug"), &mut |_| {}).unwrap_err();
    assert!(matches!(&e, PError::Config(m) if m.contains("multiple of 4096")), "{e}");

    let t = tempfile::tempdir().unwrap();
    let dev = format!("{DEV_FLAT}DEVICE_FLAT_PARTITION_MAP=system\n");
    let res = flat_recipe(t.path(), SRC_FLAT, &dev, false);
    let e = make(&opts(t.path(), res, "debug"), &mut |_| {}).unwrap_err();
    assert!(matches!(&e, PError::Config(m) if m.contains("DEVICE_FLAT_PARTITION_MAP")), "{e}");
}

#[test]
fn partition_map_sends_images_to_other_partitions() {
    let t = tempfile::tempdir().unwrap();
    let dev = format!("{DEV_FLAT}DEVICE_FLAT_PARTITION_MAP=system:system2,vendor:vendor2\nDEVICE_BLOCK_DIR=/dev/block/by-name\n");
    let res = flat_recipe(t.path(), SRC_FLAT, &dev, false);
    let rep = make(&opts(t.path(), res, "release"), &mut |_| {}).unwrap();
    let us = zip_text(&rep.packages[0], "META-INF/com/google/android/updater-script");
    assert!(us.contains("block_image_update(\"/dev/block/by-name/system2\", package_extract_file(\"system.transfer.list\")"), "{us}");
    assert!(us.contains("\"/dev/block/by-name/vendor2\""), "{us}");
    assert!(!us.contains("by-name/system\""), "{us}");
}

#[cfg(unix)]
#[test]
fn flat_script_writes_raw_files_after_the_partitions() {
    let f = FlatScript {
        devices: vec!["whyred".into()],
        models: vec![],
        rom: "r".into(),
        device: "whyred".into(),
        date: "01/01/2026".into(),
        block_dir: "/dev/block/bootdevice/by-name".into(),
        parts: vec![("system".into(), "system".into())],
        new_data_suffix: "new.dat.br".into(),
        raw: vec![("boot.img".into(), "boot".into())],
        ..Default::default()
    };
    let s = flat_updater_script(&f);
    let bi = s.find("block_image_update").unwrap();
    let raw = s.find("package_extract_file(\"boot.img\", \"/dev/block/bootdevice/by-name/boot\");").unwrap();
    assert!(bi < raw, "{s}");
    assert!(!s.contains("ro.product.model"), "no model check without models: {s}");
}

/// A fake `secilc` that records its arguments.
#[cfg(unix)]
fn fake_secilc(dir: &Path) -> PathBuf {
    let p = dir.join("secilc");
    write(&p, &format!("#!/bin/sh\necho \"$@\" > {}/args.txt\n", dir.display()));
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

#[cfg(unix)]
#[test]
fn selinux_check_reads_the_legacy_layout() {
    let t = tempfile::tempdir().unwrap();
    let l = Layout::new(&t.path().join("build"));
    let sys = Layout::tree(&l.build("system"));
    let ven = Layout::tree(&l.build("vendor"));
    for f in ["etc/selinux/plat_sepolicy.cil", "etc/selinux/mapping/27.0.cil"] {
        write(&sys.join(f), "x");
    }
    write(&ven.join("etc/selinux/plat_pub_versioned.cil"), "x");
    write(&ven.join("etc/selinux/nonplat_sepolicy.cil"), "x");
    write(&ven.join("etc/selinux/plat_sepolicy_vers.txt"), "27.0\n");
    let inp = Inputs { copy: vec!["system".into()], use_: vec!["vendor".into()], ..Default::default() };
    let tools = t.path().join("tools");
    let secilc = fake_secilc(&tools);
    let w = selinux_check(&inp, &l, &t.path().join("logs"), Some(&secilc)).unwrap();
    assert!(w.is_none(), "{w:?}");
    let args = std::fs::read_to_string(tools.join("args.txt")).unwrap();
    let files: Vec<&str> = args.split_whitespace().take_while(|a| !a.starts_with('-')).collect();
    let want = [
        sys.join("etc/selinux/plat_sepolicy.cil"),
        ven.join("etc/selinux/plat_pub_versioned.cil"),
        sys.join("etc/selinux/mapping/27.0.cil"),
        ven.join("etc/selinux/nonplat_sepolicy.cil"),
    ];
    let want: Vec<String> = want.iter().map(|p| p.to_string_lossy().into_owned()).collect();
    assert_eq!(files, want.iter().map(String::as_str).collect::<Vec<_>>());
}

#[test]
fn boot_image_gets_the_kernel_cmdline_and_ramdisk_edits() {
    let t = tempfile::tempdir().unwrap();
    let src = format!("{SRC_FLAT}SOURCE_BOOT_IMAGE=boot\n");
    let dev = format!("{DEV_FLAT}DEVICE_BOOT_IMAGE=boot\nDEVICE_BOOT_KERNEL=boot/Image.gz-dtb\nDEVICE_BOOT_KERNEL_DEBUG=boot/Image.gz-dtb-debug\nDEVICE_BOOT_CMDLINE_APPEND=androidboot.x=1\nDEVICE_BOOT_CMDLINE_APPEND_DEBUG=androidboot.selinux=permissive\n");
    let res = flat_recipe(t.path(), &src, &dev, false);
    std::fs::create_dir_all(res.join("base_devices/sdk28/dev/boot")).unwrap();
    std::fs::write(res.join("base_devices/sdk28/dev/boot/Image.gz-dtb"), b"release-kernel").unwrap();
    std::fs::write(res.join("base_devices/sdk28/dev/boot/Image.gz-dtb-debug"), b"debug-kernel").unwrap();
    write(&res.join("sources/rom/ramdisk.dev.sh"), "cp \"$2/init.samsung.rc\" \"$1/init.samsung.rc\"\n");
    write(&res.join("base_devices/sdk28/dev/ramdisk.sh"), "sed -i 's/ verify//' \"$1/fstab.qcom\"\n");
    for (bt, permissive) in [("debug", true), ("release", false)] {
        let rep = make(&opts(t.path(), res.clone(), bt), &mut |_| {}).unwrap();
        let img = BootImage::parse(&std::fs::read(&rep.images["boot"]).unwrap()).unwrap();
        assert_eq!(img.kernel(), if permissive { &b"debug-kernel"[..] } else { &b"release-kernel"[..] });
        assert!(img.cmdline().starts_with("console=ttyMSM0 androidboot.x=1"), "{}", img.cmdline());
        assert_eq!(img.cmdline().contains("androidboot.selinux=permissive"), permissive, "{bt}: {}", img.cmdline());
        let (rd, comp) = read_ramdisk(img.ramdisk()).unwrap();
        assert_eq!(comp, Compression::Gzip);
        let get = |p: &str| rd.iter().find(|e| e.path == p).map(|e| e.data.clone());
        assert_eq!(get("init.samsung.rc").unwrap(), b"svc");
        assert_eq!(get("init.rc").unwrap(), b"miui");
        assert_eq!(get("fstab.qcom").unwrap(), b"/system ext4");
        let z = rep.packages.iter().find(|z| z.to_string_lossy().ends_with("_flat.zip")).unwrap();
        let us = zip_text(z, "META-INF/com/google/android/updater-script");
        assert!(us.contains("package_extract_file(\"boot.img\", \"/dev/block/bootdevice/by-name/boot\");"), "{us}");
        let mut a = zip::ZipArchive::new(std::fs::File::open(z).unwrap()).unwrap();
        let mut b = Vec::new();
        a.by_name("boot.img").unwrap().read_to_end(&mut b).unwrap();
        assert_eq!(b, std::fs::read(&rep.images["boot"]).unwrap());
    }
}

#[test]
fn missing_boot_kernel_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let dev = format!("{DEV_FLAT}DEVICE_BOOT_IMAGE=boot\nDEVICE_BOOT_KERNEL=boot/none\n");
    let res = flat_recipe(t.path(), SRC_FLAT, &dev, false);
    let e = make(&opts(t.path(), res, "debug"), &mut |_| {}).unwrap_err();
    assert!(matches!(&e, PError::Config(m) if m.contains("DEVICE_BOOT_KERNEL")), "{e}");
}

#[test]
fn block_ota_ranges_past_the_new_data_and_the_ext4_tail_are_kept() {
    let t = tempfile::tempdir().unwrap();
    let img = t.path().join("sys.img");
    ext4(&img, &[("build.prop", b"x")]);
    let data = std::fs::read(&img).unwrap();
    let blocks = data.len() / 4096;
    // new data for the first 4 blocks only, zero up to half, erase further; the ext4 tail is
    // in no command at all
    let list = format!("4\n4\n0\n0\nerase 2,4,{}\nnew 2,0,4\nzero 2,4,{}\n", blocks - 8, blocks / 2);
    let mut br = Vec::new();
    {
        let mut w = brotli::CompressorWriter::new(&mut br, 4096, 5, 22);
        w.write_all(&data[..4 * 4096]).unwrap();
    }
    let zip = t.path().join("ota.zip");
    zip_of(&zip, &[("system.transfer.list", list.into_bytes()), ("system.new.dat.br", br)]);
    let out = t.path().join("back.img");
    rebuild_from_ota(&zip, "system", None, &out).unwrap();
    let back = std::fs::read(&out).unwrap();
    assert_eq!(back.len(), data.len(), "sized by the ext4 superblock");
    assert_eq!(&back[..4 * 4096], &data[..4 * 4096]);
    assert!(back[4 * 4096..].iter().all(|&b| b == 0));
}

#[test]
fn zips_carry_no_zip64_fields_for_small_files() {
    // recoveries of SDK 27-29 devices reject ZIP64 entries ("Invalid zip file format")
    let t = tempfile::tempdir().unwrap();
    let d = t.path().join("stage");
    write(&d.join("META-INF/com/google/android/updater-script"), "ui_print(\"x\");");
    write(&d.join("system.new.dat.br"), "data");
    let z = t.path().join("out.zip");
    tgzx_pipeline::release::zip_dir(&d, &z).unwrap();
    let b = std::fs::read(&z).unwrap();
    let mut i = 0;
    let mut n = 0;
    while let Some(off) = b[i..].windows(4).position(|w| w == b"PK\x01\x02") {
        let h = i + off;
        let needed = u16::from_le_bytes([b[h + 6], b[h + 7]]);
        let extra = u16::from_le_bytes([b[h + 30], b[h + 31]]);
        assert!(needed < 45, "version needed {needed}");
        assert_eq!(extra, 0, "extra field in a central directory entry");
        n += 1;
        i = h + 4;
    }
    assert!(n >= 2);
}

#[test]
fn unsparsed_inputs_are_kept_between_builds() {
    let t = tempfile::tempdir().unwrap();
    let res = flat_recipe(t.path(), SRC_FLAT, DEV_FLAT, false);
    // a sparse system image next to the recipe instead of the firmware zip
    let raw = t.path().join("fx/sys.img");
    let src_images = res.join("sources/rom/images");
    tgzx_fs::simg::img2simg(&raw, &src_images.join("system.img"), 4096).unwrap();
    let inputs = t.path().join("in");
    let (_, inp) = tgzx_pipeline::load(&res, "rom", "dev", "debug", &inputs).unwrap();
    let un = inp.source["system"].clone();
    assert!(un.to_string_lossy().ends_with("system.unsparsed.img"), "{}", un.display());
    let first = std::fs::metadata(&un).unwrap().modified().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    let (_, inp) = tgzx_pipeline::load(&res, "rom", "dev", "debug", &inputs).unwrap();
    assert_eq!(inp.source["system"], un);
    assert_eq!(std::fs::metadata(&un).unwrap().modified().unwrap(), first, "not unsparsed again");
    assert_eq!(read_image_file(&un, "app/Src.apk").unwrap().unwrap(), b"src");
}

#[test]
fn debug_boot_ramdisk_gets_the_adb_keys() {
    let t = tempfile::tempdir().unwrap();
    let dev = format!("{DEV_FLAT}DEVICE_BOOT_IMAGE=boot\n");
    let res = flat_recipe(t.path(), SRC_FLAT, &dev, false);
    let key = t.path().join("adbkey.pub");
    std::fs::write(&key, b"QAAAAKEY user@host\n").unwrap();
    for (bt, want) in [("debug", true), ("release", false)] {
        let mut o = opts(t.path(), res.clone(), bt);
        o.adb_keys = Some(key.clone());
        let rep = make(&o, &mut |_| {}).unwrap();
        let img = BootImage::parse(&std::fs::read(&rep.images["boot"]).unwrap()).unwrap();
        let (rd, _) = read_ramdisk(img.ramdisk()).unwrap();
        let k = rd.iter().find(|e| e.path == "adb_keys");
        assert_eq!(k.is_some(), want, "{bt}");
        if let Some(k) = k {
            assert_eq!(k.data, b"QAAAAKEY user@host\n");
            assert_eq!(k.mode, 0o100644);
        }
    }
}

#[test]
fn a_broken_vintf_manifest_fails_the_build() {
    let t = tempfile::tempdir().unwrap();
    let res = flat_recipe(t.path(), SRC_FLAT, DEV_FLAT, false);
    // the attribute value lost its quotes, like a shell quoting slip in a recipe sed
    write(
        &res.join("base_devices/sdk28/dev/vendor.sh"),
        "mkdir -p \"$1/etc/vintf\"\necho '<manifest version=\"1.0\" type=\"device\"><hal format=hidl><name>x</name></hal></manifest>' > \"$1/etc/vintf/manifest.xml\"\n",
    );
    let e = make(&opts(t.path(), res, "debug"), &mut |_| {}).unwrap_err();
    assert!(matches!(&e, PError::Config(m) if m.contains("etc/vintf/manifest.xml") && m.contains("not well-formed")), "{e}");
}

#[test]
fn a_well_formed_vintf_manifest_passes() {
    let t = tempfile::tempdir().unwrap();
    let res = flat_recipe(t.path(), SRC_FLAT, DEV_FLAT, false);
    write(
        &res.join("base_devices/sdk28/dev/vendor.sh"),
        "mkdir -p \"$1/etc/vintf\"\necho '<manifest version=\"1.0\" type=\"device\"><hal format=\"hidl\"><name>x</name></hal></manifest>' > \"$1/etc/vintf/manifest.xml\"\n",
    );
    make(&opts(t.path(), res, "debug"), &mut |_| {}).unwrap();
}
