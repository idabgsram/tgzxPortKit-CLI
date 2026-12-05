//! Recipe config and input images.

mod common;
use common::*;
use tgzx_pipeline::config::read_config;
use tgzx_pipeline::recipe::load;
use tgzx_pipeline::PError;

#[test]
fn config_parses_old_format() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("config");
    write(&p, "# c\n\nA=1\n B = two words \nC=x=y\n#D=4\nE=");
    let c = read_config(&p).unwrap();
    assert_eq!(c.get("A").unwrap(), "1");
    assert_eq!(c.get("B").unwrap(), "two words");
    assert_eq!(c.get("C").unwrap(), "x=y");
    assert_eq!(c.get("E").unwrap(), "");
    assert!(!c.contains_key("D"));
}

#[test]
fn sdk_from_source_system_image_and_inputs() {
    let t = tempfile::tempdir().unwrap();
    let res = recipe(t.path(), SRC_CFG, DEV_CFG);
    let (r, i) = load(&res, "rom", "dev", "debug", &t.path().join("work/inputs")).unwrap();
    assert_eq!((r.sdk, r.android.as_str()), (36, "16"));
    assert!(r.device_dir.ends_with("base_devices/sdk36/dev"));
    assert_eq!(i.copy, vec!["product", "system"]);
    assert_eq!(i.use_, vec!["vendor"]);
    for p in ["product", "system", "vendor"] {
        assert!(i.source[p].is_file(), "source {p}");
        assert!(i.target[p].is_file(), "target {p}");
    }
}

#[test]
fn extracts_from_sparse_ab_super() {
    let t = tempfile::tempdir().unwrap();
    let res = recipe(t.path(), SRC_CFG, DEV_CFG);
    let (_, i) = load(&res, "rom", "dev", "debug", &t.path().join("work/inputs")).unwrap();
    // target super is A/B: system comes from system_a, not system_b (empty)
    let img = tgzx_fs::ext4::Ext4Image::open(&i.target["system"]).unwrap();
    let root = img.build_tree().unwrap();
    assert!(root.children.iter().any(|c| c.name == "init"));
    // source super is sparse: the extracted image is raw ext4
    let raw = std::fs::read(&i.source["product"]).unwrap();
    assert_eq!(u16::from_le_bytes([raw[1024 + 0x38], raw[1024 + 0x39]]), 0xEF53);
}

#[test]
fn copy_and_use_overlap_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let dev = DEV_CFG.replace("DEVICE_USE_IMAGE=vendor", "DEVICE_USE_IMAGE=vendor,system");
    let res = recipe(t.path(), SRC_CFG, &dev);
    match load(&res, "rom", "dev", "debug", &t.path().join("w")) {
        Err(PError::Config(m)) => assert!(m.contains("system"), "{m}"),
        other => panic!("{:?}", other.map(|_| ())),
    }
}

#[test]
fn missing_copy_partition_is_an_error_missing_make_partition_a_warning() {
    let t = tempfile::tempdir().unwrap();
    let src = SRC_CFG.replace("SOURCE_MAKE_FILE=product,system,vendor", "SOURCE_MAKE_FILE=product,system,vendor,prism");
    let res = recipe(t.path(), &src, DEV_CFG);
    let (_, i) = load(&res, "rom", "dev", "debug", &t.path().join("w")).unwrap();
    assert!(i.warnings.iter().any(|w| w.contains("prism")), "{:?}", i.warnings);

    let t2 = tempfile::tempdir().unwrap();
    let src = SRC_CFG.replace("SOURCE_COPY_IMAGE=product,system", "SOURCE_COPY_IMAGE=product,system,odm");
    let res = recipe(t2.path(), &src.replace("vendor\n", "vendor,odm\n"), DEV_CFG);
    assert!(matches!(load(&res, "rom", "dev", "debug", &t2.path().join("w")), Err(PError::Input(_))));
}

#[test]
fn unknown_device_sdk_is_an_error() {
    let t = tempfile::tempdir().unwrap();
    let res = recipe(t.path(), SRC_CFG, DEV_CFG);
    std::fs::rename(res.join("base_devices/sdk36"), res.join("base_devices/sdk35")).unwrap();
    match load(&res, "rom", "dev", "debug", &t.path().join("w")) {
        Err(PError::Input(m)) => assert!(m.contains("sdk36"), "{m}"),
        other => panic!("{:?}", other.map(|_| ())),
    }
}
