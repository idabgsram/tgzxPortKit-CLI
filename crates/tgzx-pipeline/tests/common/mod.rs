//! Fixture recipes: tiny ext4 images, super images and recipe folders.
#![allow(dead_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use tgzx_fs::ext4::creator::Ext4Creator;
use tgzx_fs::lp::{lpmake, LpGroup, LpMakeArgs, LpPartition};

pub const ROOT: u32 = 2;
pub const CTX: &str = "u:object_r:system_file:s0";

/// ext4 image holding `files` (path -> content); parent dirs are created 0755.
pub fn ext4(path: &Path, files: &[(&str, &[u8])]) {
    let mut c = Ext4Creator::new_for_file_count(8 << 20, 64).unwrap();
    let mut dirs: HashMap<String, u32> = HashMap::new();
    for (p, data) in files {
        let mut parent = ROOT;
        let parts: Vec<&str> = p.split('/').collect();
        let mut acc = String::new();
        for d in &parts[..parts.len() - 1] {
            acc = if acc.is_empty() { d.to_string() } else { format!("{acc}/{d}") };
            parent = match dirs.get(&acc) {
                Some(i) => *i,
                None => {
                    let i = c.create_dir(parent, d, 0o755, 0, 0, 1_000, Some(CTX)).unwrap();
                    dirs.insert(acc.clone(), i);
                    i
                }
            };
        }
        c.add_file(parent, parts[parts.len() - 1], data, 0o644, 0, 0, 2_000, Some(CTX)).unwrap();
    }
    std::fs::write(path, c.finish()).unwrap();
}

/// super image with `parts` (name, image or None for an empty partition).
pub fn super_img(out: &Path, parts: &[(&str, Option<&Path>)], ab: bool, sparse: bool) {
    let mut partitions = Vec::new();
    let mut images = HashMap::new();
    for (name, img) in parts {
        let size = img.map(|p| std::fs::metadata(p).unwrap().len()).unwrap_or(0);
        let group = if ab { if name.ends_with("_b") { "main_b" } else { "main_a" } } else { "main" };
        partitions.push(LpPartition { name: name.to_string(), readonly: true, size, group: group.into() });
        if let Some(p) = img {
            images.insert(name.to_string(), p.to_path_buf());
        }
    }
    let groups = if ab {
        vec![LpGroup { name: "main_a".into(), max_size: 0 }, LpGroup { name: "main_b".into(), max_size: 0 }]
    } else {
        vec![LpGroup { name: "main".into(), max_size: 0 }]
    };
    let args = LpMakeArgs {
        device_size: 64 << 20,
        metadata_size: 65536,
        metadata_slots: if ab { 3 } else { 2 },
        sparse,
        virtual_ab: ab,
        groups,
        partitions,
        images,
        super_name: "super".into(),
    };
    lpmake(&args, out).unwrap();
}

pub fn write(p: &Path, s: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, s).unwrap();
}

pub fn sysprop(sdk: u32) -> String {
    format!("ro.build.version.sdk={sdk}\nro.build.version.release=16\n")
}

/// resources/ with source `rom` (non-A/B super holding system, product, vendor)
/// and target `dev` for sdk 36 (A/B super holding system_a, vendor_a, product_a).
pub fn recipe(root: &Path, source_cfg: &str, device_cfg: &str) -> PathBuf {
    let res = root.join("resources");
    let tmp = root.join("fx");
    std::fs::create_dir_all(&tmp).unwrap();
    let sys = tmp.join("sys.img");
    ext4(&sys, &[("system/build.prop", sysprop(36).as_bytes()), ("system/app/Src.apk", b"src")]);
    let prod = tmp.join("prod.img");
    ext4(&prod, &[("app/P.apk", b"p"), ("etc/x.conf", b"x")]);
    let ven = tmp.join("ven.img");
    ext4(&ven, &[("build.prop", b"ro.vendor.build.version.sdk=31\nro.vendor.build.version.release=12\n")]);
    let src_dir = res.join("sources/rom");
    write(&src_dir.join("config"), source_cfg);
    std::fs::create_dir_all(src_dir.join("images")).unwrap();
    super_img(&src_dir.join("images/super.img"), &[("system", Some(&sys)), ("product", Some(&prod)), ("vendor", Some(&ven))], false, true);

    let tsys = tmp.join("tsys.img");
    ext4(&tsys, &[("init", b"init"), ("system/build.prop", sysprop(31).as_bytes()), ("system/old", b"old")]);
    let tprod = tmp.join("tprod.img");
    ext4(&tprod, &[("etc/t.conf", b"t")]);
    let tven = tmp.join("tven.img");
    ext4(&tven, &[("build.prop", b"ro.vendor.build.version.sdk=31\nro.vendor.build.version.release=12\n"), ("bin/hw/x", b"hal")]);
    let dev_dir = res.join("base_devices/sdk36/dev");
    write(&dev_dir.join("config"), device_cfg);
    std::fs::create_dir_all(dev_dir.join("images")).unwrap();
    super_img(
        &dev_dir.join("images/super.img"),
        &[("system_a", Some(&tsys)), ("system_b", None), ("product_a", Some(&tprod)), ("vendor_a", Some(&tven))],
        true,
        false,
    );
    res
}

pub const SRC_CFG: &str = "# source\nSOURCE_MAKE_FILE=product,system,vendor\nSOURCE_COPY_IMAGE=product,system\nSOURCE_IMAGE_FILE=super.img\nSOURCE_AB_SLOT=false\nSOURCE_SYSTEM_AS_ROOT=true";
pub const DEV_CFG: &str = "# Device\nDEVICE_MAKE_FILE=product,system,vendor\nDEVICE_USE_IMAGE=vendor\nDEVICE_AB_SLOT=true\nDEVICE_SUPER_IMAGE=true\nDEVICE_SYSTEM_AS_ROOT=true\nDEVICE_IMAGE_FILE=super.img\nDEVICE_SUPER_SIZE=67108864\nDEVICE_IMAGE_OUTPUT_FILESYSTEM=ext4\nDEVICE_IMAGE_RELEASE_OUTPUT_FILESYSTEM=erofs\nDEVICE_FEATURE_CONFIG=lk_patch\n";
