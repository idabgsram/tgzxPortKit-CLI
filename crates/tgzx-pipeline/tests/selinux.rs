//! Which policy files are checked for each Android release, and what a bad policy does.

use std::path::PathBuf;

use tgzx_pipeline::selinux::{selinux_check, split_policy};
use tgzx_pipeline::stage::Layout;
use tgzx_pipeline::PError;
use tgzx_sepolicy::Sdk;

const POLICY: &str = include_str!("../../tgzx-sepolicy/tests/data/plat.cil");
const MAPPING: &str = include_str!("../../tgzx-sepolicy/tests/data/mapping.cil");
const VENDOR: &str = include_str!("../../tgzx-sepolicy/tests/data/vendor.cil");

struct Rom {
    dir: tempfile::TempDir,
    l: Layout,
    parts: Vec<String>,
}

impl Rom {
    fn new(parts: &[&str], sdk: u32) -> Rom {
        let dir = tempfile::tempdir().unwrap();
        let l = Layout::new(&dir.path().join("build"));
        let r = Rom { dir, l, parts: parts.iter().map(|p| p.to_string()).collect() };
        r.put("system", "build.prop", &format!("ro.build.version.sdk={sdk}\n"))
    }
    fn put(self, part: &str, path: &str, text: &str) -> Rom {
        let f = Layout::tree(&self.l.build(part)).join(path);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, text).unwrap();
        self
    }
    /// Empty files in `etc/selinux`
    fn cil(self, part: &str, names: &[&str]) -> Rom {
        names.iter().fold(self, |r, n| r.put(part, &format!("etc/selinux/{n}"), ""))
    }
    fn version(self, v: &str) -> Rom {
        self.put("vendor", "etc/selinux/plat_sepolicy_vers.txt", &format!("{v}\n"))
    }
    fn files(&self) -> Vec<String> {
        split_policy(&self.l, &self.parts).unwrap().files.into_iter().map(|(p, _)| p.replace("/etc/selinux", "")).collect()
    }
    fn missing(&self) -> Vec<String> {
        split_policy(&self.l, &self.parts).unwrap().missing
    }
    fn logs(&self) -> PathBuf {
        self.dir.path().join("logs")
    }
    fn check(&self) -> Result<Option<String>, PError> {
        selinux_check(&self.l, &self.parts, &self.logs())
    }
}

fn good() -> Rom {
    Rom::new(&["system", "vendor"], 33)
        .version("31.0")
        .put("system", "etc/selinux/plat_sepolicy.cil", POLICY)
        .put("system", "etc/selinux/mapping/31.0.cil", MAPPING)
        .put("vendor", "etc/selinux/plat_pub_versioned.cil", "")
        .put("vendor", "etc/selinux/vendor_sepolicy.cil", VENDOR)
}

#[test]
fn android_8_has_a_nonplat_policy_and_no_repeated_types() {
    let r = Rom::new(&["system", "vendor"], 26).version("26.0").cil("system", &["plat_sepolicy.cil", "mapping/26.0.cil"]).cil("vendor", &["nonplat_sepolicy.cil"]);
    assert_eq!(r.files(), ["/system/plat_sepolicy.cil", "/system/mapping/26.0.cil", "/vendor/nonplat_sepolicy.cil"]);
    assert!(r.missing().is_empty());
    assert_eq!(split_policy(&r.l, &r.parts).unwrap().sdk, Sdk(26, 0));
}

#[test]
fn android_9_takes_an_older_vendor() {
    let r = Rom::new(&["system", "vendor"], 28)
        .version("27.0")
        .cil("system", &["plat_sepolicy.cil", "mapping/27.0.cil", "mapping/27.0.compat.cil"])
        .cil("vendor", &["nonplat_sepolicy.cil"]);
    assert_eq!(r.files(), ["/system/plat_sepolicy.cil", "/system/mapping/27.0.cil", "/vendor/nonplat_sepolicy.cil"]);
    assert_eq!(split_policy(&r.l, &r.parts).unwrap().sdk, Sdk(28, 0));
}

#[test]
fn android_11_reads_every_partition_in_order() {
    let maps = ["mapping/30.0.cil", "mapping/30.0.compat.cil", "mapping/29.0.cil"];
    let r = Rom::new(&["system", "system_ext", "product", "vendor", "odm"], 30)
        .version("30.0")
        .cil("system", &["plat_sepolicy.cil"])
        .cil("system", &maps)
        .cil("system_ext", &["system_ext_sepolicy.cil"])
        .cil("system_ext", &maps)
        .cil("product", &["product_sepolicy.cil"])
        .cil("product", &maps)
        .cil("vendor", &["plat_pub_versioned.cil", "vendor_sepolicy.cil"])
        .cil("odm", &["odm_sepolicy.cil"]);
    let want = [
        "/system/plat_sepolicy.cil",
        "/system/mapping/30.0.cil",
        "/system/mapping/30.0.compat.cil",
        "/system_ext/system_ext_sepolicy.cil",
        "/system_ext/mapping/30.0.cil",
        "/system_ext/mapping/30.0.compat.cil",
        "/product/product_sepolicy.cil",
        "/product/mapping/30.0.cil",
        "/vendor/plat_pub_versioned.cil",
        "/vendor/vendor_sepolicy.cil",
        "/odm/odm_sepolicy.cil",
    ];
    assert_eq!(r.files(), want);
}

/// Partitions that are directories of another one, in an image that is the root of the phone.
#[test]
fn partitions_inside_others_are_found() {
    let r = Rom::new(&["system", "vendor"], 34)
        .version("34.0")
        .cil("vendor", &["plat_pub_versioned.cil", "vendor_sepolicy.cil"])
        .put("vendor", "odm/etc/selinux/odm_sepolicy.cil", "")
        .put("system", "system/etc/selinux/plat_sepolicy.cil", "")
        .put("system", "system/etc/selinux/mapping/34.0.cil", "")
        .put("system", "system/system_ext/etc/selinux/system_ext_sepolicy.cil", "")
        .put("system", "system/product/etc/selinux/product_sepolicy.cil", "");
    let f = r.files();
    for want in ["/system_ext/system_ext_sepolicy.cil", "/product/product_sepolicy.cil", "/odm/odm_sepolicy.cil"] {
        assert!(f.iter().any(|x| x == want), "{want}: {f:?}");
    }
    assert!(r.missing().is_empty(), "{:?}", r.missing());
}

#[test]
fn genfs_labels_follow_the_vendor() {
    let rom = |sdk, genfs: Option<&str>| {
        let r = Rom::new(&["system", "vendor"], sdk)
            .version("202504")
            .cil("system", &["plat_sepolicy.cil", "mapping/202504.cil", "plat_sepolicy_genfs_202504.cil"])
            .cil("vendor", &["plat_pub_versioned.cil", "vendor_sepolicy.cil"]);
        match genfs {
            Some(v) => r.put("vendor", "etc/selinux/genfs_labels_version.txt", v),
            None => r,
        }
    };
    let last = |r: &Rom| r.files().pop().unwrap();
    assert_eq!(last(&rom(36, Some("202504\n"))), "/system/plat_sepolicy_genfs_202504.cil");
    assert_eq!(last(&rom(35, Some("202504\n"))), "/vendor/vendor_sepolicy.cil");
    // a vendor without the file is older than the split
    assert_eq!(last(&rom(37, None)), "/vendor/vendor_sepolicy.cil");
    assert!(rom(37, None).missing().is_empty());
    assert!(rom(36, Some("202604")).missing().is_empty());
    assert_eq!(rom(37, Some("202604")).missing(), ["/system/etc/selinux/plat_sepolicy_genfs_202604.cil"]);
}

#[test]
fn a_good_policy_passes_and_is_logged() {
    let r = good();
    assert_eq!(r.check().unwrap(), None);
    let log = std::fs::read_to_string(r.logs().join("selinux/check.log")).unwrap();
    assert!(log.contains("vendor policy version 31.0"), "{log}");
    assert!(r.logs().join("selinux/2_31.0.cil").is_file());
}

#[test]
fn a_bad_rule_stops_the_build_and_names_the_line() {
    let r = good().put("vendor", "etc/selinux/vendor_sepolicy.cil", &format!("{VENDOR}(allow gone sysfs (file (read)))\n"));
    let line = VENDOR.lines().count() + 1;
    match r.check() {
        Err(PError::Selinux(m)) => assert!(m.contains(&format!("/vendor/etc/selinux/vendor_sepolicy.cil:{line}")) && m.contains("gone"), "{m}"),
        other => panic!("{other:?}"),
    }
}

/// The system does not know the vendor's version: init stops.
#[test]
fn a_missing_mapping_file_stops_the_build() {
    match good().version("29.0").check() {
        Err(PError::Selinux(m)) => assert!(m.contains("/system/etc/selinux/mapping/29.0.cil is missing"), "{m}"),
        other => panic!("{other:?}"),
    }
}

/// init loads a precompiled policy with matching checksums and never compiles the files.
#[test]
fn a_matching_precompiled_policy_makes_it_a_warning() {
    let sum = "etc/selinux/plat_sepolicy_and_mapping.sha256";
    let own = "etc/selinux/precompiled_sepolicy.plat_sepolicy_and_mapping.sha256";
    let bad = |s: &str| good().version("29.0").put("vendor", "etc/selinux/precompiled_sepolicy", "x").put("system", sum, "aa\n").put("vendor", own, s);
    assert!(bad("aa\n").check().unwrap().unwrap().contains("precompiled_sepolicy"));
    assert!(matches!(bad("bb\n").check(), Err(PError::Selinux(_))));
}

#[test]
fn nothing_to_check_is_a_warning() {
    assert!(Rom::new(&["system", "vendor"], 33).version("31.0").check().unwrap().unwrap().contains("no plat_sepolicy.cil"));
    assert!(Rom::new(&["system"], 33).cil("system", &["plat_sepolicy.cil"]).check().unwrap().unwrap().contains("no vendor"));
}


/// Android 16 and its quarterly release have the same SDK version, but not the same rules.
#[test]
fn a_quarterly_release_has_its_own_rules() {
    let with = |props: &str| {
        good().put("system", "build.prop", props).put("vendor", "etc/selinux/vendor_sepolicy.cil", &format!("{VENDOR}(policycap netif_wildcard)\n"))
    };
    let e = with("ro.build.version.sdk=36\n").check().unwrap_err().to_string();
    assert!(e.contains("netif_wildcard"), "{e}");
    let r = with("ro.build.version.sdk=36\nro.build.version.sdk_full=36.1\n");
    assert_eq!(r.check().unwrap(), None);
    assert!(std::fs::read_to_string(r.logs().join("selinux/check.log")).unwrap().contains("SDK 36.1"));
}
