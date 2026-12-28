//! Whole `make` runs on fixture recipes.

mod common;
use common::*;
use tgzx_fs::lp::{lpunpack_partition, open_super_img};
use tgzx_pipeline::images::selinux_check;
use tgzx_pipeline::make::{make, MakeOptions};
use tgzx_pipeline::recipe::read_image_file;
use tgzx_pipeline::stage::{prepare, Layout};
use tgzx_pipeline::{load, PError};

fn opts(t: &std::path::Path, res: std::path::PathBuf) -> MakeOptions {
    MakeOptions {
        resources: res,
        rom: "rom".into(),
        device: "dev".into(),
        build_type: "debug".into(),
        work: t.join("work"),
        tools: t.join("tools"),
        keep_work: false,
        tbp_key: None,
        adb_keys: None,
        reodex: None,
    }
}

#[test]
fn make_end_to_end_small() {
    let t = tempfile::tempdir().unwrap();
    let dev = DEV_CFG.replace("DEVICE_SUPER_SIZE=67108864", "DEVICE_SUPER_SIZE=1073741824");
    let res = recipe(t.path(), SRC_CFG, &dev);
    write(&res.join("sources/rom/system.sh"), "echo hello > \"$1/system/hello\"\n");
    let rep = make(&opts(t.path(), res), &mut |_| {}).unwrap();
    assert_eq!(rep.scripts, 1);
    let sup = rep.super_img.unwrap();
    let meta = open_super_img(&sup).unwrap();
    for (p, nonzero) in [("product_a", true), ("system_a", true), ("vendor_a", true), ("system_b", false)] {
        let size = meta.partition_size(p).unwrap_or_else(|| panic!("{p} missing"));
        assert_eq!(size > 0, nonzero, "{p}");
    }
    let sys = t.path().join("system_a.img");
    lpunpack_partition(&sup, "system_a", &sys).unwrap();
    assert_eq!(read_image_file(&sys, "system/hello").unwrap().unwrap(), b"hello\n");
    assert!(read_image_file(&sys, "init").unwrap().is_some());
    assert!(!t.path().join("work/build/rom_dev_debug").exists(), "workspaces removed");
}

#[test]
fn super_too_big_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let res = recipe(t.path(), SRC_CFG, DEV_CFG); // 64 MiB super
    match make(&opts(t.path(), res), &mut |_| {}) {
        Err(PError::Config(m)) => assert!(m.contains("67108864") && m.contains("more than"), "{m}"),
        other => panic!("{:?}", other.map(|_| ())),
    }
}

#[test]
fn selinux_missing_secilc_is_a_warning() {
    let t = tempfile::tempdir().unwrap();
    let res = recipe(t.path(), SRC_CFG, DEV_CFG);
    let work = t.path().join("work");
    let (r, i) = load(&res, "rom", "dev", "debug", &work.join("inputs")).unwrap();
    let l = Layout::new(&work.join("b"));
    prepare(&r, &i, &l).unwrap();
    let w = selinux_check(&i, &l, &work.join("logs"), None).unwrap();
    assert!(w.unwrap().contains("secilc"));
}

#[test]
fn selinux_missing_policy_files_is_a_warning_even_with_secilc() {
    let t = tempfile::tempdir().unwrap();
    let res = recipe(t.path(), SRC_CFG, DEV_CFG);
    let work = t.path().join("work");
    let (r, i) = load(&res, "rom", "dev", "debug", &work.join("inputs")).unwrap();
    let l = Layout::new(&work.join("b"));
    prepare(&r, &i, &l).unwrap();
    let fake = t.path().join("secilc");
    write(&fake, "");
    let w = selinux_check(&i, &l, &work.join("logs"), Some(&fake)).unwrap();
    assert!(w.unwrap().contains("files missing"));
}

/// A partition the recipe creates (`SOURCE_CREATE_IMAGE`) is checked like a copied one: its
/// policy and mapping files are part of what `secilc` compiles.
#[test]
fn selinux_check_reads_the_policy_of_created_partitions() {
    let t = tempfile::tempdir().unwrap();
    let src = format!("{}\nSOURCE_CREATE_IMAGE=system_ext\n", SRC_CFG.replace("SOURCE_MAKE_FILE=product,system,vendor", "SOURCE_MAKE_FILE=product,system,system_ext,vendor"));
    let res = recipe(t.path(), &src, DEV_CFG);
    let work = t.path().join("work");
    let (r, i) = load(&res, "rom", "dev", "debug", &work.join("inputs")).unwrap();
    assert_eq!(i.create, ["system_ext"]);
    let l = Layout::new(&work.join("b"));
    prepare(&r, &i, &l).unwrap();
    // what the recipe's system_ext.sh would put into the new partition
    let se = Layout::tree(&l.build("system_ext")).join("etc/selinux");
    write(&se.join("system_ext_sepolicy.cil"), "; system_ext policy\n");
    write(&se.join("mapping/31.0.cil"), "; system_ext mapping\n");
    let logs = work.join("logs");
    selinux_check(&i, &l, &logs, None).unwrap();
    let mut seen: Vec<String> = std::fs::read_dir(logs.join("selinux")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    seen.sort();
    assert!(seen.iter().any(|n| n.ends_with("_system_ext_sepolicy.cil")), "{seen:?}");
    assert!(seen.iter().any(|n| n.ends_with("_31.0.cil")), "{seen:?}");
}

/// A release build of the fixture: EROFS images, no super (dynamic_zip only), post-build
/// scripts, and a flashable zip whose tbp data rebuilds each image exactly.
#[test]
fn make_release_builds_the_dynamic_zip() {
    let t = tempfile::tempdir().unwrap();
    let dev = format!(
        "{}DEVICE_BUILD_OUTPUT=dynamic_zip\nDEVICE_ASSERT_MODEL=A75\n",
        DEV_CFG.replace("DEVICE_SUPER_SIZE=67108864", "DEVICE_SUPER_SIZE=1073741824")
    );
    let res = recipe(t.path(), SRC_CFG, &dev);
    let mut ub = b"ELF".to_vec();
    ub.extend_from_slice(tgzx_pipeline::release::KEY_SLOT_MAGIC);
    ub.extend_from_slice(&[0u8; 68]);
    write(&res.join("common/global/release/dynamic_zip/META-INF/com/google/android/update-binary"), "");
    std::fs::write(res.join("common/global/release/dynamic_zip/META-INF/com/google/android/update-binary"), ub).unwrap();
    write(&res.join("base_devices/sdk36/dev/post-build.sh"), "echo $4 > $1/$2/post.txt\n");
    let key = t.path().join("keys/tbp.key");
    std::fs::create_dir_all(key.parent().unwrap()).unwrap();
    std::fs::write(&key, [9u8; 32]).unwrap();
    let mut o = opts(t.path(), res);
    o.build_type = "release".into();
    o.tbp_key = Some(key);
    let rep = make(&o, &mut |_| {}).unwrap();
    assert!(rep.super_img.is_none(), "dynamic_zip release ships no super");
    assert_eq!(rep.post_scripts, 1);
    assert_eq!(std::fs::read_to_string(rep.out_dir.join("post.txt")).unwrap().trim(), "release");
    assert_eq!(rep.packages.len(), 1);
    let z = &rep.packages[0];
    let zn = z.file_name().unwrap().to_string_lossy().into_owned();
    assert!(zn.starts_with("rom_") && zn.ends_with("_dev_release_ota.zip"), "{zn}");
    assert!(rep.new_data.as_deref().unwrap().starts_with("tbp (key "));
    for (p, img) in &rep.images {
        let head = std::fs::read(img).unwrap();
        assert_eq!(&head[1024..1028], &[0xe2, 0xe1, 0xf5, 0xe0], "{p} is EROFS");
        let back = t.path().join(format!("{p}.back"));
        tgzx_pipeline::release::rebuild_from_ota(z, p, Some(&[9u8; 32]), &back).unwrap();
        assert_eq!(std::fs::read(&back).unwrap(), head, "{p} round trip");
    }
}
