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
