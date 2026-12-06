use std::process::Command;

fn tgzx() -> Command {
    Command::new(env!("CARGO_BIN_EXE_tgzx"))
}

#[test]
fn version_prints_name_and_version() {
    let out = tgzx().arg("--version").output().unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "tgzx 0.1.0");
}

#[test]
fn unknown_command_is_usage_error() {
    let out = tgzx().arg("nope").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
}

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tgzx_fs::ext4::creator::Ext4Creator;
use tgzx_fs::lp::{lpmake, LpGroup, LpMakeArgs, LpPartition};

const MIB: u64 = 1 << 20;
const CTX: &str = "u:object_r:system_file:s0";

fn pattern(len: usize, seed: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 7 + seed) % 251) as u8).collect()
}

/// ext4 image with etc/a.txt, bin/big (`big` bytes) and a symlink.
fn ext4(path: &Path, size: u64, big: usize) {
    let mut c = Ext4Creator::new_for_file_count(size, 20).unwrap();
    let etc = c.create_dir(2, "etc", 0o755, 0, 0, 0, Some(CTX)).unwrap();
    c.add_file(etc, "a.txt", b"hello\n", 0o644, 0, 0, 0, Some(CTX)).unwrap();
    let bin = c.create_dir(2, "bin", 0o755, 0, 2000, 0, Some(CTX)).unwrap();
    c.add_file(bin, "big", &pattern(big, 1), 0o755, 0, 2000, 0, Some(CTX)).unwrap();
    c.add_symlink(bin, "sh", "big", 0, 2000, 0, Some(CTX)).unwrap();
    std::fs::write(path, c.finish()).unwrap();
}

fn super_img(dir: &Path, sparse: bool) -> PathBuf {
    let mut images = HashMap::new();
    let mut partitions = Vec::new();
    for (name, size) in [("system_a", 8 * MIB), ("vendor_a", 8 * MIB), ("product_a", 4 * MIB)] {
        let p = dir.join(format!("{name}.ext4"));
        ext4(&p, size, 100_000);
        images.insert(name.to_string(), p);
        partitions.push(LpPartition { name: name.into(), readonly: true, size, group: "main_a".into() });
    }
    let out = dir.join(if sparse { "super.simg" } else { "super.img" });
    lpmake(
        &LpMakeArgs {
            device_size: 32 * MIB,
            metadata_size: 65536,
            metadata_slots: 2,
            sparse,
            virtual_ab: false,
            groups: vec![LpGroup { name: "main_a".into(), max_size: 24 * MIB }],
            partitions,
            images,
            super_name: "super".into(),
        },
        &out,
    )
    .unwrap();
    out
}

fn run_ok(args: &[&str]) -> Vec<u8> {
    let out = tgzx().args(args).output().unwrap();
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    out.stdout
}

fn json(args: &[&str]) -> serde_json::Value {
    serde_json::from_slice(&run_ok(args)).unwrap()
}

fn names(v: &serde_json::Value) -> Vec<String> {
    let mut n: Vec<String> = v["partitions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap().to_string())
        .collect();
    n.sort();
    n
}

#[test]
fn info_json_super() {
    let t = tempfile::tempdir().unwrap();
    let s = super_img(t.path(), false);
    let v = json(&["utils", "info", s.to_str().unwrap(), "--json"]);
    assert_eq!(v["type"], "super");
    assert_eq!(v["sparse"], false);
    assert_eq!(names(&v), ["product_a", "system_a", "vendor_a"]);
    assert_eq!(v["partitions"][0]["group"], "main_a");
}

#[test]
fn info_sparse_super() {
    let t = tempfile::tempdir().unwrap();
    let s = super_img(t.path(), true);
    let v = json(&["utils", "info", s.to_str().unwrap(), "--json"]);
    assert_eq!(v["type"], "super");
    assert_eq!(v["sparse"], true);
    assert_eq!(names(&v), ["product_a", "system_a", "vendor_a"]);
}

#[test]
fn lpunpack_then_convert_then_lpmake_roundtrip() {
    let t = tempfile::tempdir().unwrap();
    let s = super_img(t.path(), true);
    let parts = t.path().join("parts");
    run_ok(&["utils", "lpunpack", s.to_str().unwrap(), parts.to_str().unwrap()]);
    let sys = parts.join("system_a.img");
    let sys_erofs = t.path().join("system_a.erofs");
    run_ok(&["utils", "convert", sys.to_str().unwrap(), sys_erofs.to_str().unwrap(), "--to", "erofs"]);
    assert_eq!(json(&["utils", "info", sys_erofs.to_str().unwrap(), "--json"])["type"], "erofs");

    let out = t.path().join("new_super.img");
    let img = |n: &str, p: &Path| format!("{n}={}", p.display());
    run_ok(&[
        "utils", "lpmake",
        "--device-size", &(32 * MIB).to_string(),
        "--metadata-size", "65536",
        "--metadata-slots", "2",
        "--sparse",
        "--group", &format!("main_a:{}", 24 * MIB),
        "--partition", &format!("system_a:readonly:{}:main_a", 8 * MIB),
        "--partition", &format!("vendor_a:readonly:{}:main_a", 8 * MIB),
        "--partition", &format!("product_a:readonly:{}:main_a", 4 * MIB),
        "--image", &img("system_a", &sys_erofs),
        "--image", &img("vendor_a", &parts.join("vendor_a.img")),
        "--image", &img("product_a", &parts.join("product_a.img")),
        "--output", out.to_str().unwrap(),
    ]);
    let v = json(&["utils", "info", out.to_str().unwrap(), "--json"]);
    assert_eq!(v["sparse"], true);
    assert_eq!(names(&v), ["product_a", "system_a", "vendor_a"]);
}

#[test]
fn cat_streams_file() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("a.img");
    ext4(&p, 16 * MIB, 3 << 20);
    let got = run_ok(&["utils", "cat", p.to_str().unwrap(), "bin/big"]);
    assert!(got == pattern(3 << 20, 1));
    let ls = json(&["utils", "ls", p.to_str().unwrap(), "-R", "--json"]);
    let paths: Vec<&str> = ls.as_array().unwrap().iter().map(|e| e["path"].as_str().unwrap()).collect();
    for want in ["etc", "etc/a.txt", "bin", "bin/big", "bin/sh"] {
        assert!(paths.contains(&want), "{want} missing from {paths:?}");
    }
}

#[test]
fn info_missing_file_exit_1() {
    let out = tgzx().args(["utils", "info", "/nonexistent/x.img"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(!out.stderr.is_empty());
    assert!(out.stdout.is_empty());
}

#[test]
fn convert_ext4_default_size() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("a.ext4");
    ext4(&src, 16 * MIB, 3 << 20);
    let ero = t.path().join("a.erofs");
    run_ok(&["utils", "convert", src.to_str().unwrap(), ero.to_str().unwrap(), "--to", "erofs"]);
    let back = t.path().join("b.ext4");
    run_ok(&["utils", "convert", ero.to_str().unwrap(), back.to_str().unwrap(), "--to", "ext4"]);
    assert_eq!(std::fs::metadata(&back).unwrap().len() % MIB, 0);
    let v = json(&["utils", "info", back.to_str().unwrap(), "--json"]);
    assert_eq!(v["type"], "ext4");
    assert_eq!(run_ok(&["utils", "cat", back.to_str().unwrap(), "etc/a.txt"]), b"hello\n");
    assert!(run_ok(&["utils", "cat", back.to_str().unwrap(), "bin/big"]) == pattern(3 << 20, 1));
}

#[test]
fn unpack_repack_roundtrip() {
    let t = tempfile::tempdir().unwrap();
    let a = t.path().join("a.ext4");
    ext4(&a, 16 * MIB, 300_000);
    let ws = t.path().join("ws");
    let (a_s, ws_s) = (a.to_str().unwrap(), ws.to_str().unwrap());
    let st = json(&["--json", "utils", "unpack", a_s, ws_s]);
    assert_eq!(st["files"], 2);
    assert_eq!(st["links"], 1);
    for to in ["erofs", "ext4"] {
        let b = t.path().join(format!("b.{to}"));
        let b_s = b.to_str().unwrap();
        json(&["--json", "utils", "repack", ws_s, b_s, "--to", to]);
        assert_eq!(listing(a_s), listing(b_s), "{to}");
    }
}

/// `ls -R --json` without directory sizes (those depend on the filesystem type).
fn listing(img: &str) -> serde_json::Value {
    let mut v = json(&["--json", "utils", "ls", "-R", img]);
    for e in v.as_array_mut().unwrap() {
        if e["mode"].as_u64().unwrap() & 0o170000 == 0o040000 {
            e.as_object_mut().unwrap().remove("size");
        }
    }
    v
}

#[test]
fn sh_runs_script_and_reports_errors() {
    let t = tempfile::tempdir().unwrap();
    let res = t.path().join("res");
    std::fs::create_dir_all(&res).unwrap();
    let out = t.path().join("out");
    std::fs::create_dir_all(&out).unwrap();
    let ok = res.join("ok.sh");
    std::fs::write(&ok, "echo \"$1\" > \"$2/v\"\n").unwrap();
    let o = out.to_str().unwrap();
    let res_s = res.to_str().unwrap();
    let v = json(&["--json", "sh", ok.to_str().unwrap(), "hi", o, "--resources", res_s]);
    assert_eq!(v["exit_code"], 0);
    assert!(v["error"].is_null());
    assert_eq!(std::fs::read_to_string(out.join("v")).unwrap(), "hi\n");

    let bad = res.join("bad.sh");
    std::fs::write(&bad, "true\nfrobnicate\n").unwrap();
    let r = tgzx().args(["--json", "sh", bad.to_str().unwrap(), "--resources", res_s]).output().unwrap();
    assert_eq!(r.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&r.stdout).unwrap();
    assert_eq!(v["error"]["command"], "frobnicate");
    assert_eq!(v["error"]["line"], 2);
}

#[test]
fn sh_check_reports_files_and_unsupported() {
    let t = tempfile::tempdir().unwrap();
    std::fs::write(t.path().join("a.sh"), "echo ok\nfrobnicate\n").unwrap();
    std::fs::write(t.path().join("b.sh"), "if true; then\n").unwrap();
    let r = tgzx().args(["--json", "sh", "--check", t.path().to_str().unwrap()]).output().unwrap();
    assert_eq!(r.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&r.stdout).unwrap();
    assert_eq!(v["files"], 2);
    assert_eq!(v["parse_errors"].as_array().unwrap().len(), 1);
    assert_eq!(v["unsupported"]["frobnicate"][0]["line"], 2);
}

#[test]
fn make_usage_errors_exit_2_and_missing_recipe_exits_1() {
    let s = tgzx().arg("make").output().unwrap();
    assert_eq!(s.status.code(), Some(2));
    let t = tempfile::tempdir().unwrap();
    let s = tgzx()
        .args(["make", "nope", "dev", "--resources"])
        .arg(t.path())
        .arg("--work")
        .arg(t.path().join("w"))
        .output()
        .unwrap();
    assert_eq!(s.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&s.stderr).contains("source rom nope"), "{}", String::from_utf8_lossy(&s.stderr));
}

#[test]
fn lpmake_super_name_is_reported_by_info() {
    let t = tempfile::tempdir().unwrap();
    let sys = t.path().join("system.img");
    ext4(&sys, 4 * MIB, 1);
    let out = t.path().join("super_b.img");
    run_ok(&[
        "utils", "lpmake",
        "--device-size", &(16 * MIB).to_string(),
        "--metadata-size", "65536",
        "--metadata-slots", "3",
        "--super-name", "super_b",
        "--group", &format!("main_b:{}", 15 * MIB),
        "--partition", &format!("system_b:readonly:{}:main_b", 4 * MIB),
        "--image", &format!("system_b={}", sys.display()),
        "--output", out.to_str().unwrap(),
    ]);
    let v = json(&["utils", "info", out.to_str().unwrap(), "--json"]);
    assert_eq!(v["super_name"], "super_b");
    assert_eq!(names(&v), ["system_b"]);
}

#[test]
fn key_init_show_and_force() {
    let t = tempfile::tempdir().unwrap();
    let k = t.path().join("cfg/tbp.key");
    let run = |args: &[&str]| tgzx().args(args).env("TGZX_TBP_KEY", &k).output().unwrap();
    let show = run(&["key", "show"]);
    assert_eq!(show.status.code(), Some(1), "no key yet");
    assert!(String::from_utf8_lossy(&show.stderr).contains("tgzx key init"));
    let init = run(&["key", "init"]);
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));
    let key = std::fs::read(&k).unwrap();
    assert_eq!(key.len(), 32);
    let fp = String::from_utf8(run(&["key", "show"]).stdout).unwrap();
    let fp = fp.trim().rsplit(' ').next().unwrap().to_string();
    assert_eq!(fp.len(), 8, "{fp}");
    assert!(String::from_utf8_lossy(&init.stdout).contains(&fp));
    let again = run(&["key", "init"]);
    assert_eq!(again.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&again.stderr).contains("--force"));
    assert_eq!(std::fs::read(&k).unwrap(), key, "kept");
    let forced = run(&["key", "init", "--force"]);
    assert!(forced.status.success());
    assert!(String::from_utf8_lossy(&forced.stderr).contains("old updater"), "warns about old zips");
    assert_ne!(std::fs::read(&k).unwrap(), key);
    // never the key bytes: the outputs hold only the 8-hex fingerprint
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    for o in [&init, &forced] {
        let all = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        assert!(!all.contains(&hex[..16]));
    }
}

#[test]
fn ota_zip_writes_one_slot_partition() {
    let t = tempfile::tempdir().unwrap();
    let res = t.path().join("res");
    let dev = res.join("base_devices/sdk36/dev");
    std::fs::create_dir_all(&dev).unwrap();
    std::fs::write(dev.join("config"), "DEVICE_ASSERT_MODEL=A75\nDEVICE_RELEASE_NEW_DATA_FORMAT=tbp\n").unwrap();
    let ub = res.join("common/global/release/dynamic_zip/META-INF/com/google/android/update-binary");
    std::fs::create_dir_all(ub.parent().unwrap()).unwrap();
    let mut bin = b"ELF".to_vec();
    bin.extend_from_slice(b"TGZX_TBP_KSLOT01");
    bin.extend_from_slice(&[0u8; 68]);
    std::fs::write(&ub, &bin).unwrap();
    let img = t.path().join("vendor.img");
    std::fs::write(&img, vec![7u8; 8192]).unwrap();
    let key = t.path().join("k/tbp.key");
    let z = t.path().join("vendor_b.zip");
    let run = |extra: &[&str]| {
        let mut c = tgzx();
        c.args(["ota-zip", "dev", "--slot", "b", "-o"]).arg(&z).arg("--resources").arg(&res);
        c.arg(format!("--only=vendor={}", img.display())).env("TGZX_TBP_KEY", &key).args(extra);
        c.output().unwrap()
    };
    let no_key = run(&[]);
    assert_eq!(no_key.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&no_key.stderr).contains("tgzx key init"));
    assert!(tgzx().args(["key", "init"]).env("TGZX_TBP_KEY", &key).status().unwrap().success());
    let ok = run(&[]);
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    assert!(String::from_utf8_lossy(&ok.stdout).contains("vendor_b"));
    assert!(z.is_file());
    assert_eq!(std::fs::read(&ub).unwrap(), bin, "template untouched");
    let bad = tgzx().args(["ota-zip", "dev", "--slot", "c", "-o"]).arg(&z).arg("--resources").arg(&res)
        .arg(format!("--only=vendor={}", img.display())).output().unwrap();
    assert_eq!(bad.status.code(), Some(1));
}

fn zip_text(z: &Path, name: &str) -> String {
    use std::io::Read;
    let mut a = zip::ZipArchive::new(std::fs::File::open(z).unwrap()).unwrap();
    let mut s = String::new();
    a.by_name(name).unwrap().read_to_string(&mut s).unwrap();
    s
}

/// ota-zip fixture: resources with device `dev` (br format, no key needed) and a vendor image.
fn ota_fixture(t: &Path) -> (PathBuf, PathBuf) {
    let res = t.join("res");
    let dev = res.join("base_devices/sdk36/dev");
    std::fs::create_dir_all(&dev).unwrap();
    std::fs::write(dev.join("config"), "DEVICE_ASSERT_MODEL=A75\nDEVICE_RELEASE_NEW_DATA_FORMAT=br\n").unwrap();
    let ub = res.join("common/global/release/dynamic_zip/META-INF/com/google/android/update-binary");
    std::fs::create_dir_all(ub.parent().unwrap()).unwrap();
    std::fs::write(&ub, b"ELF").unwrap();
    let img = t.join("vendor.img");
    std::fs::write(&img, vec![7u8; 8192]).unwrap();
    (res, img)
}

#[test]
fn ota_zip_auto_slot_leaves_the_slot_to_the_updater() {
    let t = tempfile::tempdir().unwrap();
    let (res, img) = ota_fixture(t.path());
    let script = |slot: Option<&str>| {
        let z = t.path().join(format!("v_{}.zip", slot.unwrap_or("default")));
        let mut c = tgzx();
        c.args(["--json", "ota-zip", "dev", "-o"]).arg(&z).arg("--resources").arg(&res);
        c.arg(format!("--only=vendor={}", img.display()));
        if let Some(s) = slot {
            c.args(["--slot", s]);
        }
        let o = c.output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        (String::from_utf8_lossy(&o.stdout).to_string(), zip_text(&z, "META-INF/com/google/android/updater-script"))
    };
    for slot in [None, Some("auto"), Some("none")] {
        let (out, us) = script(slot);
        assert!(out.contains("\"slot\":\"auto\"") && out.contains("\"vendor\""), "{out}");
        assert!(us.contains("map_logical_partition(\"vendor\")"), "{us}");
        assert!(!us.contains("vendor_a") && !us.contains("vendor_b"), "{us}");
        assert!(us.contains("of the current slot"), "{us}");
        assert!(us.contains("getprop(\"ro.product.model\") == \"A75\""), "model check: {us}");
    }
    for (slot, full) in [("a", "vendor_a"), ("b", "vendor_b")] {
        let (out, us) = script(Some(slot));
        assert!(out.contains(&format!("\"{full}\"")), "{out}");
        assert!(us.contains(&format!("block_image_update(map_logical_partition(\"{full}\")")), "{us}");
        assert!(!us.contains("current slot"), "{us}");
    }
    // a base name ending in _a/_b is refused (it would read as an explicit slot)
    let bad = tgzx().args(["ota-zip", "dev", "-o"]).arg(t.path().join("x.zip")).arg("--resources").arg(&res)
        .arg(format!("--only=vendor_b={}", img.display())).output().unwrap();
    assert_eq!(bad.status.code(), Some(1));
}
