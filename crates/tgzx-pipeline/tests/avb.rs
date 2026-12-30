//! Signing a build for verified boot with a phone's own vbmeta images as the pattern.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use tgzx_pipeline::avb::{init_avb_key, precheck, sign, unchecked, verify, Signed};
use tgzx_pipeline::{PError, Recipe};
use tgzx_sign::signers::avb::{footer, hash_image, strip_footer, AvbKey, Chain, Descriptor, Hash, Hashtree, VbMeta};

struct Phone {
    dir: tempfile::TempDir,
    r: Recipe,
    images: BTreeMap<String, PathBuf>,
    extra: BTreeMap<String, PathBuf>,
    files: BTreeMap<String, PathBuf>,
    key: PathBuf,
}

fn put(p: &Path, data: &[u8]) -> PathBuf {
    std::fs::write(p, data).unwrap();
    p.to_path_buf()
}

/// A phone with `vbmeta` -> `vbmeta_system`, a boot partition with its own footer, and a
/// dtbo and modem the ROM does not touch.
fn phone(extra_cfg: &[(&str, &str)]) -> Phone {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let oem = AvbKey::from_pem(&AvbKey::generate_pem(2048).unwrap()).unwrap();
    let pk = oem.public().unwrap();
    let chain = |p: &str, l| Descriptor::Chain(Chain { partition: p.into(), rollback_location: l, public_key: pk.clone(), flags: 0 });
    let dtbo = put(&d.join("dtbo.img"), &[7; 5000]);
    let top = VbMeta {
        rollback_index: 5,
        flags: 3,
        descriptors: vec![
            Descriptor::Property { key: "com.android.build.boot.os_version".into(), value: b"14".to_vec() },
            chain("boot", 1),
            chain("vbmeta_system", 2),
            Descriptor::Hash(hash_image(&dtbo, "dtbo", b"salt").unwrap()),
            Descriptor::Hash(Hash { partition: "modem".into(), algorithm: "sha256".into(), ..Default::default() }),
            Descriptor::Hashtree(Hashtree { partition: "vendor".into(), algorithm: "sha1".into(), ..Default::default() }),
        ],
        ..Default::default()
    };
    let system = VbMeta { rollback_index: 9, descriptors: vec![Descriptor::Hashtree(Hashtree { partition: "system".into(), algorithm: "sha256".into(), ..Default::default() })], ..Default::default() };
    let mut files = BTreeMap::new();
    files.insert("vbmeta".to_string(), put(&d.join("stock_vbmeta.img"), &top.to_bytes(Some(&oem)).unwrap()));
    files.insert("vbmeta_system".to_string(), put(&d.join("stock_vbmeta_system.img"), &system.to_bytes(Some(&oem)).unwrap()));
    let mut images = BTreeMap::new();
    for (n, blocks) in [("system", 300usize), ("vendor", 2), ("product", 1)] {
        let data: Vec<u8> = (0..blocks * 4096).map(|i| (i * 7 + i / 4096) as u8).collect();
        images.insert(n.to_string(), put(&d.join(format!("{n}.img")), &data));
    }
    let extra = BTreeMap::from([("boot".to_string(), put(&d.join("boot.img"), &[3; 9001]))]);
    let mut device_cfg = BTreeMap::from([("DEVICE_AVB".to_string(), "true".to_string()), ("DEVICE_AVB_VBMETA".into(), "vbmeta,vbmeta_system".into())]);
    device_cfg.extend(extra_cfg.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    let r = Recipe {
        resources: d.into(),
        rom: "rom".into(),
        device: "dev".into(),
        build_type: "release".into(),
        source_dir: d.into(),
        device_dir: d.into(),
        source_cfg: Default::default(),
        device_cfg,
        sdk: 34,
        android: "14".into(),
    };
    let key = d.join("keys/avb.pem");
    init_avb_key(&key, 2048, false).unwrap();
    Phone { r, images, extra, files, key, dir }
}

impl Phone {
    fn sign(&self) -> Result<Signed, PError> {
        sign(&self.r, &self.images, &self.extra, &self.files, Some(&self.key), |_| Ok(None), self.dir.path())
    }
    fn all(&self) -> BTreeMap<String, PathBuf> {
        let mut a = self.images.clone();
        a.extend(self.extra.clone());
        a.insert("dtbo".into(), self.dir.path().join("dtbo.img"));
        a
    }
}

#[test]
fn a_signed_build_verifies_and_keeps_the_phones_structure() {
    let p = phone(&[]);
    let s = p.sign().unwrap();
    assert!(s.warnings.is_empty(), "{:?}", s.warnings);
    let (mut done, open) = verify(&s.vbmeta, &p.all()).unwrap();
    done.sort();
    assert_eq!(done, ["boot", "dtbo", "product", "system", "vbmeta_system", "vendor"]);
    assert_eq!(open, ["modem"]);

    let read = |n: &str| VbMeta::verify(&std::fs::read(&s.vbmeta.iter().find(|(x, _)| x == n).unwrap().1).unwrap()).unwrap();
    let (top, system) = (read("vbmeta"), read("vbmeta_system"));
    assert_eq!((top.flags, top.rollback_index, system.rollback_index), (0, 5, 9), "verification on, rollback index kept");
    assert!(matches!(system.partition("system"), Some(Descriptor::Hashtree(_))));
    assert!(matches!(top.partition("boot"), Some(Descriptor::Hash(_))), "the chain to the old footer is gone");
    assert!(matches!(&top.descriptors[0], Descriptor::Property { value, .. } if value == b"14"));
    let Some(Descriptor::Chain(c)) = top.partition("vbmeta_system") else { panic!() };
    assert_eq!((c.rollback_location, &c.public_key), (2, &std::fs::read(p.dir.path().join("avb_pkmd.bin")).unwrap()));
}

#[test]
fn a_changed_byte_is_found() {
    let p = phone(&[]);
    let s = p.sign().unwrap();
    let flip = |f: &Path, at: usize| {
        let mut d = std::fs::read(f).unwrap();
        d[at] ^= 1;
        std::fs::write(f, d).unwrap();
    };
    let sys = &p.images["system"];
    let h = match VbMeta::parse(&std::fs::read(&s.vbmeta[1].1).unwrap()).unwrap().partition("system") {
        Some(Descriptor::Hashtree(h)) => h.clone(),
        _ => panic!(),
    };
    for (at, word) in [(4096 * 150 + 9, "root digest"), (h.tree_offset as usize + 40, "hash tree"), (h.fec_offset as usize + 5, "FEC")] {
        flip(sys, at);
        let e = verify(&s.vbmeta, &p.all()).unwrap_err().to_string();
        assert!(e.contains(word), "{word}: {e}");
        flip(sys, at);
    }
    flip(&p.extra["boot"], 9000);
    assert!(verify(&s.vbmeta, &p.all()).unwrap_err().to_string().contains("boot.img"));
    flip(&p.extra["boot"], 9000);
    flip(&s.vbmeta[0].1, 400);
    assert!(verify(&s.vbmeta, &p.all()).is_err());
}

#[test]
fn signing_twice_starts_from_the_same_image() {
    let p = phone(&[("DEVICE_AVB_FEC", "false")]);
    let before = std::fs::read(&p.images["vendor"]).unwrap();
    p.sign().unwrap();
    let once = std::fs::metadata(&p.images["vendor"]).unwrap().len();
    let s = p.sign().unwrap();
    assert_eq!(std::fs::metadata(&p.images["vendor"]).unwrap().len(), once);
    verify(&s.vbmeta, &p.all()).unwrap();
    assert_eq!(footer(&p.images["vendor"]).unwrap().unwrap().original_size, before.len() as u64);
    assert!(strip_footer(&p.images["vendor"]).unwrap());
    assert_eq!(std::fs::read(&p.images["vendor"]).unwrap(), before);
}

#[test]
fn a_fixed_partition_is_filled_to_its_end() {
    let p = phone(&[]);
    let size = 1 << 20;
    let run = |n| sign(&p.r, &BTreeMap::from([("vendor".to_string(), p.images["vendor"].clone())]), &p.extra, &p.files, Some(&p.key), |_| Ok(Some(n)), p.dir.path());
    run(size).unwrap();
    assert_eq!(std::fs::metadata(&p.images["vendor"]).unwrap().len(), size);
    assert!(footer(&p.images["vendor"]).unwrap().is_some());
    assert!(run(4 * 4096).unwrap_err().to_string().contains("needs"));
}

#[test]
fn mistakes_are_refused_before_the_build() {
    let p = phone(&[]);
    precheck(&p.r, &p.files, Some(&p.key)).unwrap();
    let e = precheck(&p.r, &p.files, Some(&p.dir.path().join("none.pem"))).unwrap_err();
    assert!(e.to_string().contains("tgzx key avb-init"), "{e}");
    assert!(init_avb_key(&p.key, 2048, false).unwrap_err().to_string().contains("--force"));
    let q = phone(&[("DEVICE_AVB_VBMETA", "")]);
    assert!(precheck(&q.r, &q.files, Some(&q.key)).unwrap_err().to_string().contains("DEVICE_AVB_VBMETA"));
    let off = phone(&[("DEVICE_AVB", "false")]);
    precheck(&off.r, &BTreeMap::new(), None).unwrap();
}

/// The phone's own boot partition, signed in its footer, is checked too.
#[test]
fn a_chained_partition_is_checked_through_its_footer() {
    let p = phone(&[]);
    let d = p.dir.path();
    let key = AvbKey::from_pem(&std::fs::read_to_string(&p.key).unwrap()).unwrap();
    let boot = d.join("own_boot.img");
    let inner = |f: &Path| VbMeta { descriptors: vec![Descriptor::Hash(hash_image(f, "boot", b"s").unwrap())], ..Default::default() }.to_bytes(Some(&key)).unwrap();
    let mut data = vec![4u8; 8192];
    std::fs::write(&boot, &data).unwrap();
    let vb = inner(&boot);
    data.extend(&vb);
    data.resize(65536 - 64, 0);
    data.extend(b"AVBf");
    data.extend([1u32, 0].iter().flat_map(|v| v.to_be_bytes()));
    data.extend([8192u64, 8192, vb.len() as u64].iter().flat_map(|v| v.to_be_bytes()));
    data.resize(65536, 0);
    std::fs::write(&boot, &data).unwrap();
    let top = |k: Vec<u8>| {
        let c = Chain { partition: "boot".into(), rollback_location: 1, public_key: k, flags: 0 };
        put(&d.join("top.img"), &VbMeta { descriptors: vec![Descriptor::Chain(c)], ..Default::default() }.to_bytes(Some(&key)).unwrap())
    };
    let run = |f: PathBuf| verify(&[("vbmeta".into(), f)], &BTreeMap::from([("boot".to_string(), boot.clone())]));
    assert_eq!(run(top(key.public().unwrap())).unwrap().0, ["boot"]);
    assert!(run(top(vec![0; 520])).unwrap_err().to_string().contains("another key"));
    data[5] ^= 1;
    std::fs::write(&boot, &data).unwrap();
    assert!(run(top(key.public().unwrap())).unwrap_err().to_string().contains("digest"));
}

#[test]
fn a_partition_the_fstab_does_not_check_is_named() {
    let d = tempfile::tempdir().unwrap();
    assert_eq!(unchecked(d.path(), &["system"]), None);
    std::fs::create_dir(d.path().join("etc")).unwrap();
    let f = "# system /system ext4 ro wait\nsystem /system erofs ro wait,avb=vbmeta_system,logical\n/dev/block/by-name/vendor /vendor ext4 ro wait,logical\nmodem /modem ext4 ro wait\n";
    put(&d.path().join("etc/fstab.mt1"), f.as_bytes());
    let w = unchecked(d.path(), &["system", "vendor", "product"]).unwrap();
    assert!(w.contains("vendor (fstab.mt1)") && !w.contains("system (") && !w.contains("modem"), "{w}");
}
