//! Partition workspaces, exclude lists and the system-as-root merge.

mod common;
use common::*;
use tgzx_pipeline::stage::{prepare, Layout};
use tgzx_pipeline::load;
use tgzx_workspace::Workspace;

fn run(src_cfg: &str, excludes: &[(&str, &str)], build_type: &str) -> (tempfile::TempDir, Layout) {
    let t = tempfile::tempdir().unwrap();
    let res = recipe(t.path(), src_cfg, DEV_CFG);
    for (name, body) in excludes {
        write(&res.join("sources/rom/excludes").join(name), body);
    }
    let work = t.path().join("work");
    let (r, i) = load(&res, "rom", "dev", build_type, &work.join("inputs")).unwrap();
    let layout = Layout::new(&work);
    prepare(&r, &i, &layout).unwrap();
    (t, layout)
}

fn has(dir: &std::path::Path, p: &str) -> bool {
    let w = Workspace::open(dir).unwrap();
    let e = w.get(p).unwrap().is_some();
    assert_eq!(e, w.host_path(p).unwrap().exists(), "{p}: meta.db and tree/ disagree");
    e
}

#[test]
fn exclude_list_semantics() {
    let (_t, l) = run(SRC_CFG, &[("product.list", "# comment\n\napp/*\n/etc/x.conf\nmissing/thing\n")], "debug");
    for d in [l.src("product"), l.build("product")] {
        assert!(has(&d, "app"), "dir kept");
        assert!(!has(&d, "app/P.apk"), "children removed");
        assert!(!has(&d, "etc/x.conf"));
        assert!(has(&d, "etc"));
    }
}

#[test]
fn release_uses_release_list() {
    let (_t, l) = run(SRC_CFG, &[("product.list", "app\n"), ("product_release.list", "etc\n")], "release");
    assert!(has(&l.build("product"), "app"));
    assert!(!has(&l.build("product"), "etc"));
}

#[test]
fn system_as_root_merge() {
    let cfg = format!("{SRC_CFG}\nSOURCE_EMBED_SYSTEM_IMAGE=vendor");
    let (_t, l) = run(&cfg, &[], "debug");
    let b = l.build("system");
    assert!(has(&b, "init"), "target root kept");
    assert!(has(&b, "system/app/Src.apk"), "source system copied");
    assert!(!has(&b, "system/old"), "target /system replaced");
    assert!(has(&b, "vendor/build.prop"), "embedded partition merged into the root");
    let w = Workspace::open(&b).unwrap();
    let prop = std::fs::read_to_string(w.host_path("system/build.prop").unwrap()).unwrap();
    assert!(prop.contains("sdk=36"));
}

#[test]
fn use_partition_build_is_target_and_src_kept() {
    let (_t, l) = run(SRC_CFG, &[], "debug");
    assert!(has(&l.build("vendor"), "bin/hw/x"));
    assert!(has(&l.src("vendor"), "build.prop"));
    assert!(has(&l.target("system"), "system/old"));
}
